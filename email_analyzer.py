#!/usr/bin/env python3
"""
email_analyzer.py -- checks the security of an actual email message.

Give it a raw message (.eml, or pasted headers + body) and it reports:
  * AUTHENTICATION  receiver-reported SPF / DKIM / DMARC results, alignment, and independent DKIM verification
  * SPOOFING        display-name impersonation, Reply-To / Return-Path mismatches, duplicate From,
                    look-alike (punycode) sender domains
  * TRANSPORT       did the message cross the internet over encrypted hops (from Received headers)?
  * LINKS           IP-address links, text-vs-destination mismatch, '@' tricks, shorteners, punycode
  * ATTACHMENTS     executables, double extensions, macro documents, archives; SHA-256 of each
  * CONTENT         urgent-pressure wording (weak signal only)

Output is a RISK score (0 = nothing suspicious, 100 = very suspicious) and a verdict. Same principle as
the posture checker: things we could not verify are reported as unverified, not as failures.

Important limits (also shown in the report):
  * Authentication-Results is receiver-reported and is not itself cryptographic proof. DKIM signatures
    are independently verified when dkimpy and DNS access are available. A saved/forwarded copy may have
    missing or altered headers/body and therefore fail verification or remain unverified.
  * Heuristics produce false positives (marketing mail often uses tracking links and third-party senders)
    and miss novel attacks. This is a triage aid, not a replacement for a mail security gateway.
  * The message is analysed locally and never stored or sent anywhere (except the optional DMARC/SPF
    lookup of the sender's domain, which is a public DNS query).

Usage:
    python email_analyzer.py message.eml [--live] [--json]
"""

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.in",
                "com.br", "co.nz", "co.za", "com.mx", "com.cn", "com.sg", "co.kr", "com.tr", "com.ar"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
              "rebrand.ly", "tiny.cc", "shorturl.at"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "work", "country"}
DANGEROUS_EXT = {"exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "com", "pif", "lnk", "msi", "jar",
                 "hta", "ps1", "iso", "img", "dll", "reg", "wsf", "cpl"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam", "xlsb"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "ace", "cab"}
WEB_EXT = {"html", "htm", "svg", "xhtml"}
URGENT = ["urgent", "immediately", "act now", "within 24 hours", "account suspended", "account will be closed",
          "verify your account", "confirm your password", "unusual activity", "final notice", "payment overdue",
          "gift card", "wire transfer", "click here to avoid"]
INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
CATEGORY_CAPS = {"links": 40, "attachments": 45, "transport": 20, "content": 8, "spoofing": 60, "authentication": 70}
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def org_domain(domain):
    """Approximate registrable domain (no full public-suffix list; handles common 2-part suffixes)."""
    labels = (domain or "").lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else (domain or "").lower()


def addr_domain(value):
    return parseaddr(str(value or ""))[1].rpartition("@")[2].lower()


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.forms, self._href, self._text = [], 0, None, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self._href, self._text = a["href"], []
        elif tag == "form":
            self.forms += 1

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


# ---------------------------------------------------------------------------
# Parsing pieces of the message
# ---------------------------------------------------------------------------

def parse_auth_results(msg):
    """Read the TOPMOST Authentication-Results header. Returns None if absent."""
    hdrs = msg.get_all("Authentication-Results") or []
    if not hdrs:
        return None
    top = " ".join(str(hdrs[0]).split())
    def first(method):
        m = re.search(rf"\b{method}\s*=\s*([a-z]+)", top, re.I)
        return m.group(1).lower() if m else None
    dkim_all = [x.lower() for x in re.findall(r"\bdkim\s*=\s*([a-z]+)", top, re.I)]
    return {
        "authserv_id": top.split(";")[0].strip(),
        "spf": first("spf"),
        "dkim": "pass" if "pass" in dkim_all else (dkim_all[0] if dkim_all else None),
        "dmarc": first("dmarc"),
        "dkim_domains": re.findall(r"header\.d=([^\s;]+)", top, re.I),
    }



def _dkim_tag(signature, tag):
    """Return a DKIM-Signature tag value (for example d= or s=), if present."""
    match = re.search(rf"(?:^|;)\s*{re.escape(tag)}\s*=\s*([^;\s]+)", signature, re.I)
    return match.group(1).strip() if match else None


def _lookup_dkim_txt(qname):
    """Resolve one DKIM TXT record and join its character-strings as required by DNS TXT."""
    import dns.resolver

    if isinstance(qname, bytes):
        qname = qname.decode("ascii", errors="strict")
    qname = qname.rstrip(".")
    resolver = dns.resolver.Resolver()
    answers = resolver.resolve(qname, "TXT", lifetime=5)
    records = []
    for answer in answers:
        chunks = getattr(answer, "strings", None)
        if chunks is not None:
            records.append(b"".join(chunks))
        else:
            records.append("".join(answer.strings).encode("utf-8"))
    if len(records) != 1:
        raise ValueError(f"Expected one DKIM TXT record at {qname}; found {len(records)}")
    return records[0]


def verify_dkim_signatures(raw, dns_lookup=None, verifier=None):
    """Independently verify each top-level DKIM signature against its DNS public key.

    Authentication-Results is not used as proof. dns_lookup and verifier are injectable
    so the verification outcomes can be tested without live DNS or private signing keys.
    """
    data = raw if isinstance(raw, bytes) else raw.encode("utf-8", errors="replace")
    msg = BytesParser(policy=policy.default).parsebytes(data)
    headers = msg.get_all("DKIM-Signature") or []
    if not headers:
        return {"status": "not_signed", "independent": True, "signatures": [],
                "summary": "No DKIM-Signature header was found."}

    if dns_lookup is None:
        dns_lookup = _lookup_dkim_txt
    dkim_module = None
    missing_dependency = False
    if verifier is None:
        try:
            import dkim as dkim_module
        except ImportError:
            missing_dependency = True

    results = []
    if missing_dependency:
        for index, header in enumerate(headers):
            signature = " ".join(str(header).split())
            domain, selector, algorithm = (_dkim_tag(signature, tag) for tag in ("d", "s", "a"))
            results.append({"index": index, "domain": domain, "selector": selector,
                            "algorithm": algorithm, "status": "unavailable",
                            "dns_name": f"{selector}._domainkey.{domain}" if domain and selector else None})
        return {"status": "unavailable", "independent": False, "signatures": results,
                "summary": "Install dkimpy to enable independent DKIM verification."}
    for index, header in enumerate(headers):
        signature = " ".join(str(header).split())
        domain, selector, algorithm = (_dkim_tag(signature, tag) for tag in ("d", "s", "a"))
        item = {"index": index, "domain": domain, "selector": selector,
                "algorithm": algorithm, "status": "unknown", "dns_name": None}
        required_tags = ("v", "a", "d", "s", "h", "bh", "b")
        # Real dkimpy verification requires a complete signature. Injected test
        # verifiers may intentionally use compact fixtures to test DNS/tag routing.
        missing_tags = ([tag for tag in required_tags if not _dkim_tag(signature, tag)]
                        if verifier is None else [])
        if missing_tags:
            item.update(
                status="malformed",
                error="Incomplete DKIM-Signature; missing required tag(s): " + ", ".join(missing_tags),
            )
            results.append(item)
            continue

        item["dns_name"] = f"{selector}._domainkey.{domain}"
        dns_errors = []

        def dnsfunc(name, timeout=5):
            try:
                return dns_lookup(name)
            except Exception as exc:
                dns_errors.append(str(exc))
                return None

        try:
            if verifier is not None:
                valid = bool(verifier(data, index, dnsfunc))
            else:
                valid = bool(dkim_module.DKIM(data).verify(idx=index, dnsfunc=dnsfunc))
            item["status"] = "pass" if valid else "fail"
            if not valid:
                item["error"] = "The cryptographic signature did not verify."
        except Exception as exc:
            # Most exceptions are NOT proof of a bad signature (DNS, key format, malformed tags).
            # A body-hash mismatch is different: the DNS key was fetched and the signed content
            # no longer matches, which is exactly what DKIM exists to detect.
            if "body hash mismatch" in str(exc).lower() and not dns_errors:
                item["status"] = "fail"
                item["error"] = "The message body does not match the signed hash (altered after signing)."
                results.append(item)
                continue
            item["status"] = "unknown"
            item["error"] = (f"DNS key lookup could not be completed: {dns_errors[-1]}"
                             if dns_errors else f"DKIM verification could not be completed: {exc}")
        if dns_errors and item["status"] != "pass":
            item["status"] = "unknown"
            item["error"] = f"DNS key lookup could not be completed: {dns_errors[-1]}"
        results.append(item)

    statuses = [r["status"] for r in results]
    overall = ("pass" if "pass" in statuses else "unknown" if "unknown" in statuses else
               "fail" if "fail" in statuses else "malformed")
    passed = sum(status == "pass" for status in statuses)
    summary = (f"{passed} of {len(results)} DKIM signature(s) independently verified."
               if overall == "pass" else
               "DKIM verification could not be completed; this is not a signature failure."
               if overall == "unknown" else
               "No DKIM signature could be independently verified.")
    return {"status": overall, "independent": True, "signatures": results, "summary": summary}

def parse_hops(msg):
    """Received headers -> chronological hop list with encryption info."""
    hops = []
    for h in reversed(msg.get_all("Received") or []):
        text = " ".join(str(h).split())
        frm = re.search(r"\bfrom\s+(\S+)", text, re.I)
        by = re.search(r"\bby\s+(\S+)", text, re.I)
        ver = re.search(r"(TLS\s?v?1[._][0-3]|TLSv1\.[0-3]|version=(TLS[\w.]+))", text, re.I)
        encrypted = bool(ver or re.search(r"\bwith\s+\S*ESMTPS\S*|using TLS|cipher=|\bTLS\b", text, re.I))
        internal = False
        ip_match = re.search(r"\[([0-9a-fA-F:.]+)\]", text.split(";")[0])
        if ip_match:
            try:
                ip = ipaddress.ip_address(ip_match.group(1))
                internal = ip.is_loopback or ip.is_link_local or any(ip in net for net in INTERNAL_NETS if net.version == ip.version)
            except ValueError:
                pass
        if frm and frm.group(1).lower().strip("[]") in ("localhost", "127.0.0.1", "::1"):
            internal = True
        hops.append({"from": frm.group(1) if frm else "?", "by": by.group(1) if by else "?",
                     "encrypted": encrypted, "tls_version": (ver.group(0) if ver else None),
                     "internal": bool(internal)})
    return hops


def _bodies(msg):
    texts, htmls = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_filename():
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode(errors="ignore")
        (htmls if ctype == "text/html" else texts).append(str(content))
    return texts, htmls


def _attachments(msg):
    out = []
    for part in msg.walk():
        name = part.get_filename()
        if not name or part.is_multipart():
            continue
        data = part.get_payload(decode=True) or b""
        out.append({"filename": str(name), "content_type": part.get_content_type(),
                    "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    return out


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def analyze_email(raw, lookup_sender=False, lookup=None):
    """
    raw: bytes or str of the full message. lookup_sender: also query the sender domain's public
    DMARC/SPF (needs network). lookup: injectable function(domain)->{"dmarc":..., "spf":...} for tests.
    """
    data = raw if isinstance(raw, bytes) else raw.encode("utf-8", errors="replace")
    msg = BytesParser(policy=policy.default).parsebytes(data)
    findings, notes = [], []

    def add(cat, sev, issue, advice, points):
        findings.append({"category": cat, "severity": sev, "issue": issue, "advice": advice, "points": points})

    # --- identity ---------------------------------------------------------
    froms = msg.get_all("From") or []
    from_hdr = str(froms[0]) if froms else ""
    display, from_addr = parseaddr(from_hdr)
    from_domain = from_addr.rpartition("@")[2].lower()
    from_org = org_domain(from_domain)
    return_path_domain = addr_domain(msg.get("Return-Path"))
    reply_to_domain = addr_domain(msg.get("Reply-To"))

    if not from_domain:
        add("spoofing", "medium", "No readable From address", "Treat the sender as unverified.", 10)
    if len(froms) > 1:
        add("spoofing", "high", "Message has more than one From header",
            "Duplicate From headers are used to confuse mail clients. Do not trust the sender.", 30)
    if display:
        for d in re.findall(r"\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b", display.lower()):
            if org_domain(d) != from_org:
                add("spoofing", "high", f"Display name mentions '{d}' but the message was sent from {from_domain}",
                    "Check the real address, not the display name. Verify through a separate channel.", 25)
                break
    if reply_to_domain and org_domain(reply_to_domain) != from_org:
        add("spoofing", "medium", f"Reply-To goes to a different domain ({reply_to_domain}) than From ({from_domain})",
            "Replies would go somewhere other than the apparent sender. Common in scams, also in some legitimate mailing tools.", 12)
    if "xn--" in from_domain:
        add("spoofing", "medium", f"Sender domain uses punycode ({from_domain}), which can hide look-alike characters",
            "Compare the domain character by character with the real one.", 12)
    if not msg.get("Message-ID"):
        add("spoofing", "low", "No Message-ID header", "Legitimate mail servers almost always add one.", 4)
    if not msg.get("Date"):
        add("spoofing", "low", "No Date header", "Legitimate mail servers almost always add one.", 4)

    # --- authentication ---------------------------------------------------
    auth = parse_auth_results(msg)
    dkim_sigs = [" ".join(str(h).split()) for h in (msg.get_all("DKIM-Signature") or [])]
    sig_domains = [m.group(1).lower() for s in dkim_sigs for m in [re.search(r"\bd=([^\s;]+)", s)] if m]
    dkim_verification = verify_dkim_signatures(data)
    aligned_dkim = any(org_domain(d) == from_org for d in sig_domains) if sig_domains else None
    aligned_spf = (org_domain(return_path_domain) == from_org) if return_path_domain else None
    for s in dkim_sigs:
        if re.search(r"\ba=rsa-sha1\b", s, re.I):
            add("authentication", "low", "A DKIM signature uses the outdated rsa-sha1 algorithm",
                "The sender should move to rsa-sha256.", 3)

    verified = auth is not None
    if auth is None:
        rspf = re.match(r"\s*(pass|fail|softfail|neutral|none)", str(msg.get("Received-SPF", "")), re.I)
        auth = {"authserv_id": None, "spf": rspf.group(1).lower() if rspf else None,
                "dkim": None, "dmarc": None, "dkim_domains": []}
        notes.append("No Authentication-Results header found, so DKIM and DMARC results could not be verified. "
                     "Forwarded or re-saved copies often lose it. Open the original message in your mail client "
                     "and export it with full headers.")
        add("authentication", "info", "Authentication could not be verified (no Authentication-Results header)",
            "Re-export the original message with full headers for a complete check.", 0)

    dmarc, spf, dkim = auth["dmarc"], auth["spf"], auth["dkim"]
    if dmarc == "fail":
        add("authentication", "high", "DMARC failed: the message is not properly authenticated for the From domain",
            "Do not trust the sender, and do not click links or open attachments.", 35)
    elif dmarc == "none":
        add("authentication", "medium", "The sender domain publishes no DMARC policy, so spoofing it is not blocked",
            "The message may still be genuine, but nothing prevented it from being forged.", 8)
    if spf in ("fail", "softfail"):
        add("authentication", "high" if spf == "fail" else "medium",
            f"SPF {spf}: the sending server is not authorized by the envelope sender's domain",
            "The message came from a server the domain does not list.", 15 if spf == "fail" else 10)
    elif spf in ("none", "neutral"):
        add("authentication", "low", f"SPF result is '{spf}': the domain does not restrict who may send for it",
            "No protection against forged envelope senders.", 4)
    elif spf in ("permerror",):
        add("authentication", "medium", "SPF record is broken (permerror)", "The sender's SPF setup needs fixing.", 6)
    if dkim == "fail":
        add("authentication", "high", "DKIM signature failed verification: the message may have been altered or forged",
            "Do not trust the content.", 15)
    elif dkim in ("none",) or (verified and dkim is None and not dkim_sigs):
        add("authentication", "medium", "The message is not DKIM-signed", "The content has no cryptographic proof of origin.", 8)
    if dkim_verification["status"] == "fail":
        add("authentication", "high",
            "Independent DKIM cryptographic verification failed",
            "The signature did not validate against the public key published for its selector. Treat the message as untrusted.", 20)
    elif dkim_verification["status"] in ("pass", "unknown", "unavailable"):
        notes.append(dkim_verification["summary"])
    if verified and dmarc is None and aligned_spf is False and aligned_dkim in (False, None):
        add("authentication", "medium", "Neither SPF nor DKIM aligns with the visible From domain, so DMARC would fail",
            "The visible sender is not the domain that authenticated the message.", 15)
    elif aligned_spf is False and aligned_dkim is False and dmarc is None:
        add("authentication", "medium", "Neither SPF nor DKIM aligns with the visible From domain",
            "Authentication could not be confirmed and nothing ties the message to the From domain.", 10)
    elif aligned_spf is False and dmarc == "pass":
        pass  # normal for mailing services: DKIM aligned, so DMARC passes

    if lookup_sender and from_domain:
        try:
            if lookup is None:
                import checks
                d = checks.check_dmarc(from_domain)
                found = {"dmarc": d.get("policy") if d.get("present") else ("missing" if d.get("present") is False else None)}
            else:
                found = lookup(from_domain)
            pol = found.get("dmarc")
            if pol in ("missing", "none"):
                add("spoofing", "medium", f"{from_domain} does not enforce DMARC (policy: {pol}), so anyone can forge it without being blocked",
                    "Treat messages claiming to be from this domain with extra care.", 10)
            elif pol in ("quarantine", "reject"):
                notes.append(f"{from_domain} enforces DMARC (p={pol}), which makes forging it much harder.")
        except Exception as e:
            notes.append(f"Sender-domain lookup was skipped ({e}).")

    # --- transport --------------------------------------------------------
    hops = parse_hops(msg)
    if not hops:
        notes.append("No Received headers, so transport encryption could not be checked.")
    for i, h in enumerate(hops, 1):
        if h["internal"]:
            continue
        if not h["encrypted"]:
            add("transport", "medium", f"Hop {i} ({h['from']} -> {h['by']}) shows no TLS: the message crossed that link unencrypted",
                "Mail servers should use TLS between organizations (see MTA-STS in the posture checker).", 10)
        elif h["tls_version"] and re.search(r"1[._][01]\b", h["tls_version"]):
            add("transport", "medium", f"Hop {i} used an outdated TLS version ({h['tls_version']})",
                "TLS 1.0 and 1.1 are deprecated.", 10)

    # --- links ------------------------------------------------------------
    texts, htmls = _bodies(msg)
    links = []
    for body in texts:
        links += [(u.rstrip(".,;"), "") for u in re.findall(r"https?://[^\s<>\"')\]]+", body)]
    forms = 0
    for body in htmls:
        p = _LinkParser()
        try:
            p.feed(body)
        except Exception:
            pass
        links += p.links
        forms += p.forms
    link_report, seen = [], set()
    for href, text in links:
        if not href.lower().startswith(("http://", "https://")) or href in seen:
            continue
        seen.add(href)
        parts = urlsplit(href)
        host = (parts.hostname or "").lower()
        flags = []
        try:
            ipaddress.ip_address(host); flags.append("ip-address")
            add("links", "high", f"Link goes to a raw IP address ({host})", "Legitimate services use domain names. Do not click.", 15)
        except ValueError:
            pass
        if "@" in parts.netloc:
            flags.append("userinfo")
            add("links", "high", f"Link contains '@' to disguise its real destination ({host})", "Do not click.", 15)
        if "xn--" in host:
            flags.append("punycode")
            add("links", "medium", f"Link uses a punycode domain ({host}), possibly a look-alike", "Compare the domain carefully.", 10)
        if host in SHORTENERS or org_domain(host) in SHORTENERS:
            flags.append("shortener")
            add("links", "low", f"Link uses a URL shortener ({host}), which hides the destination", "Expand it safely before opening.", 5)
        if host.rsplit(".", 1)[-1] in RISKY_TLDS:
            flags.append("risky-tld")
            add("links", "low", f"Link uses a TLD often abused for abuse/phishing (.{host.rsplit('.', 1)[-1]})", "Be cautious.", 4)
        if parts.scheme == "http":
            flags.append("no-https")
            add("links", "low", f"Link is not encrypted (http://{host})", "Credentials entered there could be intercepted.", 3)
        m = re.search(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", text.lower()) if text else None
        if m and re.search(r"[a-z]{2,}$", m.group(1)) and host and org_domain(m.group(1)) != org_domain(host):
            flags.append("text-mismatch")
            add("links", "medium", f"Link text shows '{m.group(1)}' but actually goes to {host}",
                "A classic phishing trick (also used by some marketing trackers). Hover to check the real destination.", 15)
        link_report.append({"url": href, "text": text, "host": host, "flags": flags})
    if forms:
        add("links", "medium", "The message contains an HTML form", "Legitimate email almost never collects data inside the message.", 12)

    # --- attachments ------------------------------------------------------
    atts = _attachments(msg)
    for a in atts:
        name = a["filename"].lower()
        ext = name.rsplit(".", 1)[-1] if "." in name else ""
        if re.search(r"\.\w{2,5}\.(exe|scr|js|bat|cmd|com|pif|lnk|vbs|hta)$", name):
            a["flag"] = "double-extension"
            add("attachments", "high", f"'{a['filename']}' has a double extension designed to look harmless",
                "Do not open it.", 30)
        elif ext in DANGEROUS_EXT:
            a["flag"] = "executable"
            add("attachments", "high", f"'{a['filename']}' is an executable or script file type (.{ext})", "Do not open it.", 30)
        elif ext in MACRO_EXT:
            a["flag"] = "macro-document"
            add("attachments", "medium", f"'{a['filename']}' is a macro-enabled Office document", "Macros are a common malware route.", 15)
        elif ext in WEB_EXT:
            a["flag"] = "web-page"
            add("attachments", "medium", f"'{a['filename']}' is an HTML-type attachment, often used for credential phishing", "Do not open it in a browser.", 12)
        elif ext in ARCHIVE_EXT:
            a["flag"] = "archive"
            add("attachments", "low", f"'{a['filename']}' is an archive that can hide its contents", "Scan before extracting.", 5)

    # --- content ----------------------------------------------------------
    body_text = " ".join(texts + [re.sub(r"<[^>]+>", " ", h) for h in htmls]).lower()
    hits = [p for p in URGENT if p in body_text]
    if len(hits) >= 2:
        add("content", "low", "Pressure or urgency wording (weak signal): " + ", ".join(hits[:4]),
            "Scammers rely on urgency. Verify requests through a separate channel.", 6)

    # --- score ------------------------------------------------------------
    by_cat = {}
    for f in findings:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + f["points"]
    risk = min(100, sum(min(v, CATEGORY_CAPS.get(c, 30)) for c, v in by_cat.items()))
    verdict = "high risk" if risk >= 60 else "suspicious" if risk >= 25 else "low risk"
    findings.sort(key=lambda f: (SEVERITY_RANK[f["severity"]], -f["points"]))

    report = {
        "verdict": verdict, "risk_score": risk,
        "authentication_verified": verified,
        "dkim_independently_verified": dkim_verification["status"] == "pass",
        "dkim_verification": dkim_verification,
        "auth": {**auth, "aligned_spf": aligned_spf, "aligned_dkim": aligned_dkim, "dkim_signature_domains": sig_domains},
        "sender": {"display_name": display, "address": from_addr, "from_domain": from_domain,
                   "return_path_domain": return_path_domain or None, "reply_to_domain": reply_to_domain or None},
        "findings": findings, "hops": hops, "links": link_report, "attachments": atts, "notes": notes,
        "subject": str(msg.get("Subject", "")),
    }
    report["summary"] = summarize(report)
    return report


def summarize(r):
    top = next((f for f in r["findings"] if f["severity"] in ("high", "medium")), None)
    base = {"high risk": "This message shows strong signs of being malicious or forged.",
            "suspicious": "This message has some suspicious signs and deserves caution.",
            "low risk": "No strong warning signs were found."}[r["verdict"]]
    if top:
        base += f" Main concern: {top['issue']}."
    if not r["authentication_verified"]:
        base += " Authentication could not be verified, so treat this result as incomplete."
    return base


def main():
    p = argparse.ArgumentParser(description="Analyze the security of an email message")
    p.add_argument("file", help=".eml file ('-' for stdin)")
    p.add_argument("--live", action="store_true", help="also look up the sender domain's DMARC policy (network)")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    raw = sys.stdin.buffer.read() if a.file == "-" else open(a.file, "rb").read()
    r = analyze_email(raw, lookup_sender=a.live)
    if a.json:
        print(json.dumps(r, indent=2))
        return
    print(f"{r['verdict'].upper()}  (risk {r['risk_score']}/100)\n{r['summary']}\n")
    for f in r["findings"]:
        print(f"[{f['severity']:<6}] {f['issue']}\n         -> {f['advice']}")
    for n in r["notes"]:
        print("note:", n)


if __name__ == "__main__":
    main()
