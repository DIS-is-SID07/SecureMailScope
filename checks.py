#!/usr/bin/env python3
"""
checks.py -- collects the raw email-security findings for a domain.

Upgrades over the original posture_checker.py:
  * Unknown vs. absent: a DNS timeout returns None, not "missing".
  * SPF: real "all" qualifier parsing (+all is not ~all) and a 10-lookup count.
  * DKIM: key-strength check (flags keys shorter than 2048 bits).
  * MX TLS: negotiated version/cipher AND a second, verified handshake to
    judge the certificate (chain, hostname, expiry).
  * DNSSEC and DANE (TLSA) checks.
  * Safety: domain validation + refusal to connect to private/loopback/
    link-local addresses (stops the tool being used to probe internal networks).
  * Speed: checks run concurrently.

Usage:
    python checks.py example.com
"""

import argparse
import base64
import contextvars
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import dns.exception
import dns.resolver
from threading import Lock

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

DEFAULT_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "s1", "s2", "mail"]
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class UnsafeTarget(ValueError):
    """Raised when a hostname resolves to a non-public address."""


# ---------------------------------------------------------------------------
# Input validation / SSRF guard
# ---------------------------------------------------------------------------

def validate_domain(value):
    d = (value or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split("@")[-1].rstrip(".")
    if not DOMAIN_RE.match(d):
        raise ValueError(f"'{value}' doesn't look like a valid domain name")
    return d


def is_public_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


def resolve_public(host, port):
    """Resolve host and return one IP, refusing anything non-public."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = [i[4][0] for i in infos]
    if not ips:
        raise OSError(f"{host} did not resolve")
    bad = [ip for ip in ips if not is_public_ip(ip)]
    if bad:
        raise UnsafeTarget(f"{host} resolves to a non-public address ({bad[0]}); refusing to connect")
    return ips[0]


# ---------------------------------------------------------------------------
# DNS helpers
# ---------------------------------------------------------------------------

# DNS reliability controls. Public fallback resolvers are used only after the
# machine's configured resolver fails. Override/disable them with the
# SECUREMAILSCOPE_DNS_FALLBACKS environment variable (comma-separated IPs).
_DNS_TIMEOUT = float(os.getenv("SECUREMAILSCOPE_DNS_TIMEOUT", "2.0"))
_DNS_RETRIES = max(1, int(os.getenv("SECUREMAILSCOPE_DNS_RETRIES", "2")))
_DNS_FALLBACKS = [x.strip() for x in os.getenv(
    "SECUREMAILSCOPE_DNS_FALLBACKS", "1.1.1.1,8.8.8.8"
).split(",") if x.strip()]
_DNS_DIAGNOSTICS = []
_DNS_DIAGNOSTICS_LOCK = Lock()


def _dns_resolver_candidates():
    """Return system-configured DNS servers followed by optional fallbacks."""
    try:
        system = list(dns.resolver.Resolver(configure=True).nameservers)
    except Exception:
        system = []
    candidates = []
    for server in system + _DNS_FALLBACKS:
        if server not in candidates:
            candidates.append(server)
    return candidates


def _dns_query_server(name, rtype, server):
    """Query one resolver. Kept separate to make failover easy to test."""
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [server]
    resolver.timeout = _DNS_TIMEOUT
    resolver.lifetime = _DNS_TIMEOUT
    return list(resolver.resolve(name, rtype, lifetime=_DNS_TIMEOUT))


_DIAG_CTX = contextvars.ContextVar("securemailscope_dns_diag", default=None)


class _DiagCollector:
    """Per-assessment diagnostics sink, so concurrent scans never see each other's DNS problems."""

    def __init__(self):
        self.items, self.lock = [], Lock()

    def add(self, item):
        with self.lock:
            if len(self.items) < 100:
                self.items.append(item)


def _add_dns_diagnostic(item):
    collector = _DIAG_CTX.get()
    if collector is not None:
        collector.add(item)
        return
    # Outside assess_domain (direct calls): keep the module-level list for backward compatibility.
    with _DNS_DIAGNOSTICS_LOCK:
        # Keep the report compact even if a domain has many SPF includes.
        if len(_DNS_DIAGNOSTICS) < 100:
            _DNS_DIAGNOSTICS.append(item)


def _resolve(name, rtype):
    """Resolve with retry/failover; [] means a confirmed negative answer.

    None is reserved for a lookup that failed against every configured
    resolver. The report records the failure class rather than treating it as
    proof that a security record is absent.
    """
    candidates = _dns_resolver_candidates()
    if not candidates:
        _add_dns_diagnostic({"name": name, "type": rtype,
                             "status": "resolver_unavailable",
                             "detail": "No system or fallback DNS resolvers are configured"})
        return None

    errors = []
    for server_index, server in enumerate(candidates):
        for attempt in range(1, _DNS_RETRIES + 1):
            try:
                answer = _dns_query_server(name, rtype, server)
                if errors:
                    _add_dns_diagnostic({
                        "name": name, "type": rtype, "status": "recovered",
                        "resolver": str(server), "attempt": attempt,
                        "prior_errors": errors,
                    })
                return answer
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                # These are DNS negative answers, not transport failures.
                return []
            except dns.exception.DNSException as exc:
                kind = type(exc).__name__
                errors.append({"resolver": str(server), "attempt": attempt,
                               "error": kind, "detail": str(exc)[:240]})
            except OSError as exc:
                errors.append({"resolver": str(server), "attempt": attempt,
                               "error": type(exc).__name__, "detail": str(exc)[:240]})

    _add_dns_diagnostic({"name": name, "type": rtype, "status": "failed",
                         "error": errors[-1]["error"] if errors else "unknown",
                         "attempts": errors})
    return None


def _name_exists(domain):
    """True if the name exists in DNS, False on NXDOMAIN, None if it could not be determined."""
    for server in _dns_resolver_candidates():
        try:
            _dns_query_server(domain, "A", server)
            return True
        except dns.resolver.NoAnswer:
            return True                      # name exists, just has no A record (e.g. mail-only domain)
        except dns.resolver.NXDOMAIN:
            return False
        except (dns.exception.DNSException, OSError):
            continue
    return None


def query_txt(name):
    recs = _resolve(name, "TXT")
    if recs is None:
        return None
    return [b"".join(r.strings).decode(errors="ignore") for r in recs]


def _parse_tags(record):
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


# ---------------------------------------------------------------------------
# DNS-based checks
# ---------------------------------------------------------------------------

# SPF syntax helpers. This is a posture-oriented parser, not a complete
# RFC 7208 check_host() evaluator: a full SPF result also needs the connecting
# IP address, MAIL FROM identity, HELO identity, and macro expansion context.
_SPF_DOMAIN = re.compile(r"^[A-Za-z0-9._%{}:+-]+$")
_SPF_MODIFIER = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]*)=(.+)$")


def _spf_record_for(domain):
    """Return (record, error). error is None when exactly one record exists."""
    txt = query_txt(domain)
    if txt is None:
        return None, "dns_error"
    records = [r.strip() for r in txt if r.strip().lower().startswith("v=spf1")]
    if len(records) > 1:
        return None, "multiple_spf_records"
    if not records:
        return None, "no_spf_record"
    return records[0], None


def _parse_spf_record(record):
    """Validate common RFC 7208 SPF terms and return parsed terms/modifiers.

    Macro-bearing domain-specs are accepted but cannot be recursively resolved
    by this static posture scanner. Unknown modifiers are allowed by RFC 7208.
    """
    tokens = record.split()
    errors, mechanisms, modifiers = [], [], {}
    if not tokens or tokens[0].lower() != "v=spf1":
        return {"valid": False, "errors": ["record must begin with v=spf1"],
                "mechanisms": [], "modifiers": {}}

    all_count = 0
    for token in tokens[1:]:
        mod = _SPF_MODIFIER.fullmatch(token)
        if mod:
            name, value = mod.group(1).lower(), mod.group(2)
            if name in ("redirect", "exp"):
                if name in modifiers:
                    errors.append(f"duplicate {name} modifier")
                if not value or not _SPF_DOMAIN.fullmatch(value):
                    errors.append(f"invalid {name} domain-spec")
                modifiers[name] = value
            # RFC 7208 requires unknown modifiers to be ignored.
            continue

        m = re.fullmatch(r"([+\-~?]?)([A-Za-z][A-Za-z0-9]*)(.*)", token)
        if not m:
            errors.append(f"invalid SPF term: {token}")
            continue
        qualifier, name, rest = m.group(1) or "+", m.group(2).lower(), m.group(3)
        valid = False
        if name == "all":
            valid = rest == ""
            all_count += 1
        elif name in ("include", "exists"):
            valid = rest.startswith(":") and bool(rest[1:]) and bool(_SPF_DOMAIN.fullmatch(rest[1:]))
        elif name in ("a", "mx"):
            # Optional :domain-spec, /cidr4, and //cidr6.
            valid = re.fullmatch(r"(?::[A-Za-z0-9._%{}:+-]+)?(?:/[0-9]{1,2})?(?://[0-9]{1,3})?", rest) is not None
        elif name == "ptr":
            valid = rest == "" or (rest.startswith(":") and bool(_SPF_DOMAIN.fullmatch(rest[1:])))
        elif name == "ip4":
            try:
                ipaddress.IPv4Network(rest[1:], strict=False) if rest.startswith(":") else None
                valid = rest.startswith(":")
            except ValueError:
                valid = False
        elif name == "ip6":
            try:
                ipaddress.IPv6Network(rest[1:], strict=False) if rest.startswith(":") else None
                valid = rest.startswith(":")
            except ValueError:
                valid = False
        else:
            errors.append(f"unknown SPF mechanism: {name}")
            continue
        if not valid:
            errors.append(f"invalid syntax for {name}: {token}")
        else:
            mechanisms.append({"name": name, "qualifier": qualifier, "raw": token,
                               "argument": rest[1:] if rest.startswith(":") else None})

    if all_count > 1:
        errors.append("more than one all mechanism")
    return {"valid": not errors, "errors": errors, "mechanisms": mechanisms,
            "modifiers": modifiers}


def analyze_spf(domain, _stack=None, _depth=0):
    """Analyze SPF syntax and a conservative recursive DNS-lookup upper bound.

    The count includes DNS-querying SPF terms (include/a/mx/ptr/exists/redirect),
    recursively follows literal include/redirect targets, and accounts for MX
    RR expansion. Macro-bearing targets make the estimate incomplete.
    """
    stack = set(_stack or ())
    domain = domain.rstrip(".").lower()
    if _depth > 20 or domain in stack:
        return {"valid": False, "lookup_count": None, "complete": False,
                "errors": ["SPF include/redirect recursion loop or excessive depth"],
                "all_qualifier": None, "redirect": False}
    stack.add(domain)
    record, err = _spf_record_for(domain)
    if err:
        return {"valid": False if err == "multiple_spf_records" else None,
                "lookup_count": None, "complete": False, "errors": [err],
                "all_qualifier": None, "redirect": False}

    parsed = _parse_spf_record(record)
    if not parsed["valid"]:
        return {"valid": False, "lookup_count": None, "complete": False,
                "errors": parsed["errors"], "record": record,
                "all_qualifier": None, "redirect": bool(parsed["modifiers"].get("redirect"))}

    count, complete, errors = 0, True, []
    all_qualifier = next((m["qualifier"] for m in parsed["mechanisms"] if m["name"] == "all"), None)
    for mechanism in parsed["mechanisms"]:
        name, target = mechanism["name"], mechanism.get("argument")
        if name not in ("include", "a", "mx", "ptr", "exists"):
            continue
        count += 1
        if name == "mx":
            mx_target = target or domain
            mx_records = _resolve(mx_target, "MX")
            if mx_records is None:
                complete = False
            else:
                # RFC 7208 counts MX RR processing in addition to the mx term.
                count += len(mx_records)
        if name == "include":
            if not target or "%" in target:
                complete = False
                continue
            child = analyze_spf(target, stack, _depth + 1)
            if child.get("lookup_count") is None:
                complete = False
            else:
                count += child["lookup_count"]
            complete = complete and child.get("complete", False)
            if child.get("valid") is False or child.get("errors") == ["no_spf_record"]:
                errors.append(f"include target {target} has no valid SPF record")
            elif child.get("valid") is None:
                complete = False

    redirect_target = parsed["modifiers"].get("redirect")
    effective_qualifier = all_qualifier
    # RFC 7208: redirect is ignored when an all mechanism exists.
    if redirect_target and all_qualifier is None:
        count += 1
        if "%" in redirect_target:
            complete = False
        else:
            child = analyze_spf(redirect_target, stack, _depth + 1)
            if child.get("lookup_count") is None:
                complete = False
            else:
                count += child["lookup_count"]
            complete = complete and child.get("complete", False)
            if child.get("valid") is False or child.get("errors") == ["no_spf_record"]:
                errors.append(f"redirect target {redirect_target} has no valid SPF record")
            elif child.get("valid") is None:
                complete = False
            if effective_qualifier is None:
                effective_qualifier = child.get("effective_all_qualifier") or child.get("all_qualifier")

    return {"valid": not errors, "lookup_count": count, "complete": complete,
            "errors": errors, "record": record, "all_qualifier": all_qualifier,
            "effective_all_qualifier": effective_qualifier,
            "redirect": bool(redirect_target), "redirect_target": redirect_target,
            "uses_ptr": any(m["name"] == "ptr" for m in parsed["mechanisms"])}


def count_spf_lookups(domain, _depth=0):
    """Compatibility wrapper: return recursive lookup estimate, or None."""
    result = analyze_spf(domain, _depth=_depth)
    return result.get("lookup_count") if result.get("complete") else None


def check_spf(domain):
    analysis = analyze_spf(domain)
    if analysis.get("errors") == ["dns_error"]:
        return {"present": None, "analysis": analysis}
    if analysis.get("errors") == ["no_spf_record"]:
        return {"present": False, "analysis": analysis}
    if analysis.get("errors") == ["multiple_spf_records"]:
        return {"present": True, "valid": False,
                "analysis": analysis, "error": "multiple SPF records"}
    if analysis.get("record") is None:
        return {"present": True, "valid": False, "analysis": analysis}
    qualifier = analysis.get("effective_all_qualifier") or analysis.get("all_qualifier")
    return {
        "present": True,
        "valid": analysis.get("valid"),
        "record": analysis["record"],
        "all_qualifier": qualifier,
        "direct_all_qualifier": analysis.get("all_qualifier"),
        "redirect": analysis.get("redirect", False),
        "redirect_target": analysis.get("redirect_target"),
        "lookups": analysis.get("lookup_count") if analysis.get("complete") else None,
        "lookup_count_complete": analysis.get("complete", False),
        # Unresolved includes can only ADD lookups, so a partial count is a valid lower bound.
        "lookup_lower_bound": analysis.get("lookup_count"),
        "spf_errors": analysis.get("errors", []),
        "uses_ptr": analysis.get("uses_ptr", False),
        "analysis": analysis,
    }


def _dmarc_lookup_chain(domain):
    """Domain, then its parents down to two labels (never a bare TLD), at most 8 names.

    Simplified DMARC policy discovery: if a domain publishes no DMARC record of its own, the policy of
    its closest parent domain applies. This is not a full implementation of RFC 9989's tree walk
    (psd handling is not implemented).
    """
    labels = domain.split(".")
    chain = [domain] + [".".join(labels[i:]) for i in range(1, len(labels) - 1)]
    return chain[:8]


def check_dmarc(domain):
    """Find the DMARC policy that applies to `domain`, falling back to parent domains.

    Any DNS failure before a record is found returns present=None (unknown): an unanswered query at a
    lower level could hide a record that overrides a parent's policy, so we never guess.
    """
    for level, name in enumerate(_dmarc_lookup_chain(domain)):
        txt = query_txt(f"_dmarc.{name}")
        if txt is None:
            return {"present": None}
        recs = [r for r in txt if r.lower().startswith("v=dmarc1")]
        if not recs:
            continue
        tags = _parse_tags(recs[0])
        p = tags.get("p", "none").lower()
        sp = tags.get("sp", p).lower()
        inherited = level > 0
        return {
            "present": True,
            "record": recs[0],
            "inherited": inherited,
            "policy_domain": name,
            # For an inherited record, the policy that governs THIS (sub)domain is the parent's sp= (else p=).
            "policy": sp if inherited else p,
            "subdomain_policy": sp,
            "record_policy": p,
            "np": tags.get("np"),
            "testing": tags.get("t"),
            "pct": tags.get("pct", "100"),
            "rua": tags.get("rua"),
        }
    return {"present": False}


def _dkim_key_is_weak(tags):
    """RSA keys shorter than 2048 bits: a 1024-bit SPKI is ~162 bytes, 2048-bit ~294."""
    if tags.get("k", "rsa").lower() != "rsa":
        return False
    key = tags.get("p", "").replace(" ", "")
    try:
        der = base64.b64decode(key + "=" * (-len(key) % 4))
    except Exception:
        return False
    return 0 < len(der) < 250


def check_dkim(domain, selectors):
    results = {}
    for sel in selectors:
        txt = query_txt(f"{sel}._domainkey.{domain}")
        if txt is None:
            results[sel] = {"found": None}
            continue
        rec = next((r for r in txt if "p=" in r), None)
        tags = _parse_tags(rec) if rec else {}
        if rec and tags.get("p"):
            results[sel] = {"found": True, "weak": _dkim_key_is_weak(tags)}
        else:
            results[sel] = {"found": False}
    return {
        "any_selector_found": any(v.get("found") for v in results.values()),
        "checked_selectors": results,
    }


def selectors_from_headers(text):
    """Pull DKIM selectors out of pasted email headers (DKIM-Signature: ... s=selector; d=domain)."""
    selectors = []
    for block in re.findall(r"DKIM-Signature:[^\r\n]*(?:\r?\n[ \t][^\r\n]*)*", text or "", flags=re.I):
        m = re.search(r"(?:^|[;\s])s=([A-Za-z0-9._-]+)", block)
        if m and m.group(1) not in selectors:
            selectors.append(m.group(1))
    return selectors


def check_mx(domain):
    """Return MX hosts, including SMTP's implicit-MX fallback when applicable."""
    recs = _resolve(domain, "MX")
    if recs is None:
        return {"present": None, "servers": [], "status": "mx_dns_error"}
    if recs:
        # RFC 7505 null MX explicitly declares that the domain accepts no mail.
        if len(recs) == 1 and str(recs[0].exchange).rstrip(".") == "":
            return {"present": False, "servers": [], "null_mx": True,
                    "status": "explicit_no_mail"}
        servers = sorted((r.preference, str(r.exchange).rstrip(".")) for r in recs)
        servers = [(pref, host) for pref, host in servers if host]
        return {"present": bool(servers), "servers": servers, "null_mx": False,
                "implicit_mx": False, "status": "mx_records"}

    # RFC 5321: if no MX RR exists, the domain itself is the implicit MX.
    a = _resolve(domain, "A")
    aaaa = _resolve(domain, "AAAA")
    if a is None or aaaa is None:
        return {"present": None, "servers": [], "status": "implicit_mx_dns_error"}
    if a or aaaa:
        return {"present": True, "servers": [(0, domain)], "null_mx": False,
                "implicit_mx": True, "status": "implicit_mx_fallback"}
    return {"present": False, "servers": [], "null_mx": False,
            "implicit_mx": False, "status": "no_mx_or_address"}


def check_mta_sts(domain):
    """Check MTA-STS discovery TXT and HTTPS policy separately.

    A DNS/HTTPS timeout is unknown, not evidence that MTA-STS is absent.
    This validates the published policy structure but does not implement an
    SMTP sender's complete policy-cache and MX enforcement behaviour.
    """
    if requests is None:
        return {"present": None, "status": "dependency_missing",
                "error": "requests library is not installed"}
    discovery = query_txt(f"_mta-sts.{domain}")
    if discovery is None:
        return {"present": None, "status": "dns_error",
                "error": "Could not query _mta-sts TXT record"}

    records = [r.strip() for r in discovery if r.strip().lower().startswith("v=stsv1")]
    if not records:
        return {"present": False, "status": "not_published"}
    if len(records) != 1:
        return {"present": True, "valid": False, "status": "invalid_discovery",
                "error": "Expected exactly one MTA-STS discovery TXT record"}

    tags = _parse_tags(records[0])
    if tags.get("v", "").upper() != "STSV1" or not tags.get("id"):
        return {"present": True, "valid": False, "status": "invalid_discovery",
                "discovery_record": records[0],
                "error": "MTA-STS discovery record requires v=STSv1 and an id tag"}

    host = f"mta-sts.{domain}"
    try:
        resolve_public(host, 443)
    except UnsafeTarget as e:
        return {"present": True, "valid": False, "status": "unsafe_policy_host",
                "discovery_record": records[0], "id": tags["id"], "error": str(e)}
    except OSError as e:
        return {"present": True, "valid": None, "status": "policy_host_unreachable",
                "discovery_record": records[0], "id": tags["id"], "error": str(e)}

    try:
        resp = requests.get(f"https://{host}/.well-known/mta-sts.txt", timeout=8,
                            allow_redirects=False)
    except requests.exceptions.RequestException as e:
        return {"present": True, "valid": None, "status": "policy_fetch_error",
                "discovery_record": records[0], "id": tags["id"], "error": str(e)}

    if resp.status_code != 200:
        # RFC 8461 requires HTTP 200 and explicitly forbids following redirects.
        if 300 <= resp.status_code < 400:
            return {"present": True, "valid": False, "status": "policy_redirect",
                    "discovery_record": records[0], "id": tags["id"],
                    "http_status": resp.status_code,
                    "error": "MTA-STS policy endpoint returned a redirect; redirects are not followed"}
        # A published discovery record with a missing policy is a broken
        # deployment; transient/server errors remain unverified.
        if resp.status_code in (404, 410):
            return {"present": True, "valid": False, "status": "policy_missing",
                    "discovery_record": records[0], "id": tags["id"],
                    "http_status": resp.status_code,
                    "error": "Discovery TXT exists but HTTPS policy file is missing"}
        return {"present": True, "valid": None, "status": "policy_http_error",
                "discovery_record": records[0], "id": tags["id"],
                "http_status": resp.status_code,
                "error": "HTTPS policy endpoint returned a non-200 response"}

    policy = {}
    mx_patterns = []
    # RFC 8461: for duplicated non-repeated fields, the first value wins.
    for line in resp.text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            return {"present": True, "valid": False, "status": "invalid_policy",
                    "discovery_record": records[0], "id": tags["id"],
                    "error": f"Malformed policy line: {line}"}
        key, value = line.split(":", 1)
        key, value = key.strip().lower(), value.strip()
        if key == "mx":
            if not value:
                return {"present": True, "valid": False, "status": "invalid_policy",
                        "discovery_record": records[0], "id": tags["id"],
                        "error": "Empty mx pattern in MTA-STS policy"}
            mx_patterns.append(value)
        elif key not in policy:
            policy[key] = value
        # Repeated non-mx fields are ignored after their first occurrence.

    mode = policy.get("mode", "").lower()
    try:
        max_age = int(policy.get("max_age", ""))
    except ValueError:
        max_age = -1
    valid = (policy.get("version") == "STSv1" and mode in ("enforce", "testing", "none")
             and 0 <= max_age <= 31557600
             and (mode == "none" or bool(mx_patterns)))
    if not valid:
        return {"present": True, "valid": False, "status": "invalid_policy",
                "discovery_record": records[0], "id": tags["id"],
                "mode": mode or None, "max_age": policy.get("max_age"),
                "mx": mx_patterns,
                "error": "Policy has missing, duplicate, or invalid required fields"}

    return {"present": True, "valid": True, "status": "valid_policy",
            "discovery_record": records[0], "id": tags["id"],
            "mode": mode, "max_age": str(max_age), "mx": mx_patterns}



def _mta_sts_mx_pattern_matches(pattern, hostname):
    """Match an RFC 8461 MX pattern against a discovered MX hostname."""
    pattern = pattern.rstrip(".").lower()
    hostname = hostname.rstrip(".").lower()
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return hostname.endswith("." + suffix) and hostname != suffix
    return hostname == pattern


def correlate_mta_sts_mx(policy_result, mx_result):
    """Add coverage evidence showing whether policy MX patterns cover DNS MX hosts.

    A syntactically valid policy remains valid; coverage is reported separately
    because DNS MX changes can make a previously published policy stale.
    """
    if not policy_result or policy_result.get("valid") is not True:
        return policy_result
    patterns = policy_result.get("mx", [])
    hosts = [host for _, host in (mx_result or {}).get("servers", [])]
    matched = [host for host in hosts if any(
        _mta_sts_mx_pattern_matches(pattern, host) for pattern in patterns
    )]
    unmatched = [host for host in hosts if host not in matched]
    result = dict(policy_result)
    result["mx_hosts_checked"] = hosts
    result["mx_hosts_matched"] = matched
    result["mx_hosts_unmatched"] = unmatched
    result["mx_coverage"] = ("no_mx_hosts_observed" if not hosts else
                             "complete" if not unmatched else "incomplete")
    return result


def check_tls_rpt(domain):
    txt = query_txt(f"_smtp._tls.{domain}")
    if txt is None:
        return {"present": None}
    recs = [r for r in txt if r.strip().lower().startswith("v=tlsrptv1")]
    return {"present": bool(recs), "record": recs[0] if recs else None}


def check_dnssec(domain):
    """Report DNSKEY publication only; this does not validate the DNSSEC chain."""
    recs = _resolve(domain, "DNSKEY")
    present = None if recs is None else bool(recs)
    return {"dnskey_present": present, "chain_validated": None,
            "note": "DNSKEY presence is a signal only; cryptographic chain validation is not implemented."}


def check_dane(mx_host):
    """Report TLSA publication only; authentication and certificate matching are not performed."""
    recs = _resolve(f"_25._tcp.{mx_host}", "TLSA")
    present = None if recs is None else bool(recs)
    note = ("TLSA records were observed; DNSSEC authentication and certificate association are not validated."
            if present else "No TLSA records were observed for this host." if present is False
            else "TLSA publication could not be determined because the DNS lookup failed.")
    return {"present": present, "validated": None, "note": note}


# ---------------------------------------------------------------------------
# MX TLS check
# ---------------------------------------------------------------------------

def _read_reply(sock):
    buf = b""
    for _ in range(20):
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf += chunk
        last = buf.rstrip(b"\r\n").split(b"\n")[-1]
        if len(last) >= 4 and last[3:4] == b" ":
            break
    return buf.decode(errors="ignore")


def _inspection_context():
    """Context that accepts anything, so we can *observe* what the server negotiates."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, ssl.SSLError):
        pass
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def _starttls_handshake(host, ip, verify, timeout):
    """Connect to ip:25, run STARTTLS, return the TLS socket (None if STARTTLS isn't offered)."""
    sock = socket.create_connection((ip, 25), timeout=timeout)
    try:
        sock.settimeout(timeout)
        _read_reply(sock)
        sock.sendall(b"EHLO postureclient.local\r\n")
        if "STARTTLS" not in _read_reply(sock).upper():
            sock.close()
            return None
        sock.sendall(b"STARTTLS\r\n")
        _read_reply(sock)
        ctx = ssl.create_default_context() if verify else _inspection_context()
        return ctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        sock.close()
        raise


def check_mx_tls(host, timeout=6):
    """
    Phase 1 (inspect): what TLS version/cipher does the server negotiate?
    Phase 2 (verify): does the certificate pass full validation + expiry?
    Many networks block outbound port 25; then reachable=False and the
    scorer treats these checks as unknown rather than failed.
    """
    result = {"reachable": False}
    try:
        ip = resolve_public(host, 25)
        tls = _starttls_handshake(host, ip, False, timeout)
    except (OSError, ssl.SSLError, UnsafeTarget) as e:
        result["error"] = str(e)
        return result

    if tls is None:
        result.update(reachable=True, starttls=False)
        return result
    with tls:
        cipher = tls.cipher()
        result.update(reachable=True, starttls=True, tls_version=tls.version(),
                      cipher=cipher[0] if cipher else None)

    try:
        verified = _starttls_handshake(host, ip, True, timeout)
        if verified is not None:
            with verified:
                cert = verified.getpeercert()
            days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
            result["cert_days_left"] = round(days)
            result["cert_state"] = "expiring" if days < 30 else "valid"
    except ssl.SSLCertVerificationError as e:
        result["cert_state"] = "invalid"
        result["cert_detail"] = e.verify_message
    except (OSError, ssl.SSLError) as e:
        result["cert_state"] = None
        result["cert_detail"] = str(e)
    return result


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

def _submit(executor, fn, *args):
    """Submit with a copy of the current context so worker threads share this scan's diagnostics sink."""
    return executor.submit(contextvars.copy_context().run, fn, *args)


def assess_domain(domain, dkim_selectors=None, mx_tls=True):
    """Run every check concurrently. Raises ValueError for an invalid domain.

    mx_tls=False skips the port-25 TLS/certificate probes (used for bulk scans).
    If the name does not exist in DNS (NXDOMAIN) the result has domain_exists=False and no other checks.
    """
    domain = validate_domain(domain)
    selectors = list(dkim_selectors or DEFAULT_SELECTORS)
    collector = _DiagCollector()
    token = _DIAG_CTX.set(collector)
    try:
        exists = _name_exists(domain)
        base = {"domain": domain, "checked_at": datetime.now(timezone.utc).isoformat(), "domain_exists": exists}
        if exists is False:
            return {**base, "dns_diagnostics": list(collector.items)}

        with ThreadPoolExecutor(max_workers=4) as ex:
            futures = {
                "spf": _submit(ex, check_spf, domain),
                "dmarc": _submit(ex, check_dmarc, domain),
                "dkim": _submit(ex, check_dkim, domain, selectors),
                "mx": _submit(ex, check_mx, domain),
                "mta_sts": _submit(ex, check_mta_sts, domain),
                "tls_rpt": _submit(ex, check_tls_rpt, domain),
                "dnssec": _submit(ex, check_dnssec, domain),
            }
            results = {k: f.result() for k, f in futures.items()}

        # Compare the published MTA-STS MX patterns with the MX hosts observed in DNS.
        results["mta_sts"] = correlate_mta_sts_mx(results.get("mta_sts"), results.get("mx"))

        # Check every published MX host (sampling only a few can miss a weaker backup MX).
        hosts = [h for _, h in results["mx"].get("servers", [])]
        with ThreadPoolExecutor(max_workers=min(4, max(1, len(hosts)))) as ex:
            tls_f = {h: _submit(ex, check_mx_tls, h) for h in hosts} if mx_tls else {}
            dane_f = {h: _submit(ex, check_dane, h) for h in hosts}
            results["mx_tls"] = {h: f.result() for h, f in tls_f.items()}
            results["dane"] = {h: f.result() for h, f in dane_f.items()}

        return {**base, "dns_diagnostics": list(collector.items), **results}
    finally:
        _DIAG_CTX.reset(token)


def main():
    parser = argparse.ArgumentParser(description="Collect raw email-security findings for a domain")
    parser.add_argument("domain")
    parser.add_argument("--selector", action="append", default=[], help="DKIM selector to try (repeatable)")
    args = parser.parse_args()
    try:
        print(json.dumps(assess_domain(args.domain, args.selector or None), indent=2, default=str))
    except ValueError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
