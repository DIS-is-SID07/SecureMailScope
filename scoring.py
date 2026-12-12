#!/usr/bin/env python3
"""
scoring.py -- the single source of truth for how a domain is scored.

Used by: the training-data generator (labels), the dashboard (rules mode),
the AI layer (findings text), and the tests. Change a weight here and it
changes everywhere.

Key ideas
---------
* Every check ends up in one STATE (e.g. dmarc -> "none"), or None if we
  could not determine it. Unknown is NOT a failure: unknown checks are left
  out of the score and reduce evidence coverage.
* score = 100 * points_earned / points_possible, over the KNOWN checks only.
* Weights are project-defined priorities, not probabilities or IETF-mandated
  values. The score is a posture index, not a measured breach probability.
* Findings (issue / severity / fix) come from the table below, not from an
  LLM, so the explanation can never contradict the score.
"""

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}

# check key -> (label, weight, [(state, fraction_of_points, severity, issue, fix), ...])
# States are ordered worst -> best. Position in the list is the integer code
# the ML model sees (unknown = -1).
SPEC = {
    "spf": ("SPF", 20, [
        ("invalid", 0.0, "high", "SPF record is invalid or has a permanent configuration error",
         "Correct the SPF syntax, remove duplicate SPF records, and repair invalid include/redirect targets."),
        ("missing", 0.0, "high", "No SPF record published",
         "Publish an SPF record listing your authorized mail senders and ending in -all."),
        ("open", 0.0, "high", "SPF does not restrict senders (+all, ?all, or no 'all' term)",
         "End the record with -all (or ~all while rolling out) so unlisted senders are not accepted."),
        ("soft", 0.95, "low", "SPF uses soft fail (~all), a common and acceptable choice",
         "Once every legitimate sender is listed, tighten the record to -all."),
        ("hard", 1.0, None, None, None),
    ]),
    "spf_lookups": ("SPF lookup reliability", 5, [
        ("exceeded", 0.0, "medium", "SPF needs more than 10 DNS lookups, so receivers may treat it as a permanent error",
         "Flatten includes or remove unused mechanisms to get under the 10-lookup limit."),
        ("ok", 1.0, None, None, None),
    ]),
    "dmarc": ("DMARC", 21, [
        ("missing", 0.0, "high", "No DMARC record published",
         "Publish a DMARC record at _dmarc.<domain>, begin with monitoring, and move toward enforcement after reviewing reports."),
        ("none", 0.25, "high", "DMARC main-domain policy is monitor-only (p=none); it does not request quarantine or rejection",
         "Review aggregate reports and move to quarantine or reject when legitimate mail is correctly authenticated. Receivers may still apply their own filtering."),
        ("quarantine", 0.75, "low", "DMARC main-domain policy requests quarantine rather than rejection",
         "Consider p=reject after reports show legitimate mail is correctly authenticated."),
        ("reject", 1.0, None, None, None),
    ]),
    "dmarc_subdomain": ("DMARC subdomain policy (sp= or inherited p=)", 9, [
        ("missing", 0.0, "medium", "Subdomain DMARC policy could not be established",
         "Verify the DMARC record and its inherited or explicit subdomain policy."),
        ("none", 0.25, "medium", "DMARC subdomain policy is monitor-only",
         "Review reports for subdomains and move toward quarantine or reject when safe."),
        ("quarantine", 0.75, "low", "DMARC subdomain policy requests quarantine rather than rejection",
         "Consider reject after validating legitimate subdomain mail."),
        ("reject", 1.0, None, None, None),
    ]),
    "dkim": ("DKIM", 20, [
        ("weak", 0.4, "medium", "DKIM key looks shorter than 2048 bits",
         "Rotate to a 2048-bit RSA key (or Ed25519)."),
        ("strong", 1.0, None, None, None),
    ]),
    "mta_sts": ("MTA-STS", 20, [
        ("invalid", 0.0, "high", "MTA-STS discovery or HTTPS policy is published but invalid",
         "Correct the _mta-sts TXT record and HTTPS policy file, then verify the policy from an external network."),
        ("disabled", 0.0, "medium", "MTA-STS policy is published in mode none (disabled)",
         "Use testing mode first, then enforce mode after validating all MX hosts."),
        ("missing", 0.0, "medium", "MTA-STS discovery is not published",
         "Publish a _mta-sts TXT record and a matching policy at https://mta-sts.<domain>/.well-known/mta-sts.txt."),
        ("testing", 0.5, "low", "MTA-STS is present but not in enforce mode",
         "Switch the policy mode to enforce after testing."),
        ("enforce", 1.0, None, None, None),
    ]),
    "tls_rpt": ("TLS-RPT", 5, [
        ("missing", 0.0, "low", "TLS-RPT is not configured, so TLS delivery failures go unreported",
         "Publish a _smtp._tls TXT record with a reporting address."),
        ("present", 1.0, None, None, None),
    ]),
    # Bonus diagnostics only: network/ISP policies commonly block outbound SMTP/25.
    # These observations are shown in reports but never affect score or coverage.
    "mx_tls": ("MX TLS version", 0, [
        ("none", 0.0, "high", "Mail server does not offer STARTTLS, so mail can be delivered unencrypted",
         "Enable STARTTLS with a valid certificate on every MX host."),
        ("old", 0.0, "high", "Mail server negotiates a TLS version older than 1.2",
         "Disable TLS 1.0/1.1 and enable TLS 1.2 or 1.3."),
        ("tls12", 0.9, None, None, None),
        ("tls13", 1.0, None, None, None),
    ]),
    "mx_cert": ("MX certificate", 0, [
        ("invalid", 0.0, "medium", "Mail server certificate failed validation (expired, wrong hostname, or untrusted chain)",
         "Install a certificate from a trusted CA that matches the MX hostname."),
        ("expiring", 0.7, "medium", "Mail server certificate expires within 30 days",
         "Renew the certificate and automate renewal."),
        ("valid", 1.0, None, None, None),
    ]),
    "dnssec": ("DNSKEY publication (advanced signal only)", 0, [
        ("unsigned", 0.0, "low", "No DNSKEY record was observed; this scan does not perform DNSSEC chain validation",
         "If DNSSEC is intended, enable it at the DNS host and registrar, then validate the chain from the root."),
        ("signed", 1.0, None, None, None),
    ]),
    "dane": ("TLSA publication (advanced signal only; not DANE validation)", 0, [
        ("missing", 0.0, "low", "No TLSA records were observed for the mail servers",
         "If deploying DANE for SMTP, publish TLSA records and ensure DNSSEC validation succeeds."),
        ("present", 1.0, None, None, None),
    ]),
}

CHECK_KEYS = list(SPEC)
# ML must use the same scored checks as the official rubric. Bonus diagnostics
# are deliberately excluded so network-dependent MX observations cannot sway it.
MODEL_FEATURE_KEYS = [key for key, (_, weight, _) in SPEC.items() if weight > 0]
TOTAL_WEIGHT = sum(w for _, w, _ in SPEC.values())
TIER_LOW_MIN = 80     # score >= 80 -> low risk
TIER_MEDIUM_MIN = 55  # score >= 55 -> medium risk, else high


def state_names(key):
    return [o[0] for o in SPEC[key][2]]


def state_code(key, state):
    """Integer code used as the ML feature. Unknown -> -1."""
    return -1 if state is None else state_names(key).index(state)


def tier_for(score):
    if score is None:
        return "unknown"
    if score >= TIER_LOW_MIN:
        return "low"
    if score >= TIER_MEDIUM_MIN:
        return "medium"
    return "high"


def normalize_states(states):
    """Fill in missing keys with None, validate names, apply dependencies."""
    out = {}
    for key in CHECK_KEYS:
        val = (states or {}).get(key)
        if val is not None and val not in state_names(key):
            raise ValueError(f"Invalid state {val!r} for check {key!r}")
        out[key] = val
    # Dependent checks are meaningless when their parent isn't there.
    if out["spf"] in (None, "missing", "invalid"):
        out["spf_lookups"] = None
    if out["dmarc"] in (None, "missing"):
        out["dmarc_subdomain"] = None
    if out["mx_tls"] in (None, "none"):
        out["mx_cert"] = None
    return out


def states_to_vector(states, keys=None):
    """Encode states; default preserves the full diagnostic vector for compatibility."""
    s = normalize_states(states)
    keys = CHECK_KEYS if keys is None else keys
    return [state_code(k, s[k]) for k in keys]


def model_states_to_vector(states):
    """ML input contains scored posture checks only, never network bonus probes."""
    return states_to_vector(states, MODEL_FEATURE_KEYS)


def evaluate(states):
    """Rule-based score for a dict of check states."""
    s = normalize_states(states)
    earned = known = 0.0
    checks, findings, diagnostics, unverified = [], [], [], []
    for key, (label, weight, options) in SPEC.items():
        state = s[key]
        bonus_only = weight == 0
        if state is None:
            # Unavailable bonus diagnostics do not make the scored assessment incomplete.
            if not bonus_only:
                unverified.append(label)
            checks.append({"key": key, "label": label, "state": "unknown",
                           "weight": weight, "earned": None,
                           "role": "bonus" if bonus_only else "scored"})
            continue
        _, frac, sev, issue, fix = next(o for o in options if o[0] == state)
        earned += weight * frac
        known += weight
        checks.append({"key": key, "label": label, "state": state,
                       "weight": weight, "earned": round(weight * frac, 1),
                       "role": "bonus" if bonus_only else "scored"})
        # Confirmed bonus-check weaknesses remain visible, but never enter the
        # official findings list or affect score/coverage/completeness.
        if issue:
            item = {"check": key, "label": label, "severity": sev,
                    "issue": issue, "fix": fix, "weight": weight}
            if bonus_only:
                diagnostics.append(item)
            else:
                findings.append(item)
    findings.sort(key=lambda f: (SEVERITY_RANK[f["severity"]], -f["weight"]))
    score = round(100 * earned / known) if known else None
    coverage = round(100 * known / TOTAL_WEIGHT)
    return {
        "score": score,
        "tier": tier_for(score),
        "assessment_status": "complete" if not unverified else "incomplete",
        "confidence": coverage,
        "checks": checks,
        "findings": findings,
        "diagnostics": diagnostics,
        "unverified": unverified,
        "states": s,
    }


# ---------------------------------------------------------------------------
# raw checker output -> states
# ---------------------------------------------------------------------------

def _worst(key, found_states):
    """Return worst verified host state without hiding unresolved MX hosts.

    A verified hard failure is still reportable even if another host timed out.
    If all observed hosts are healthy but one or more are unknown, the overall
    domain result remains unknown because the unresolved host could be weaker.
    """
    known = [s for s in found_states if s is not None]
    if not known:
        return None
    worst = min(known, key=lambda s: state_names(key).index(s))
    definitive_failures = {"mx_tls": {"none", "old"}, "mx_cert": {"invalid"}}
    if any(s is None for s in found_states) and worst not in definitive_failures.get(key, set()):
        return None
    return worst


def _tls_version_state(host):
    if not host.get("reachable"):
        return None
    if not host.get("starttls"):
        return "none"
    v = host.get("tls_version") or ""
    if v == "TLSv1.3":
        return "tls13"
    if v == "TLSv1.2":
        return "tls12"
    return "old" if v else None


def raw_to_states(raw):
    """Convert checks.assess_domain() output into check states."""
    s = {}

    spf = raw.get("spf") or {}
    if spf.get("present") is False:
        s["spf"] = "missing"
    elif spf.get("present"):
        if spf.get("valid") is False:
            s["spf"] = "invalid"
        else:
            q = spf.get("all_qualifier")
            if q == "-":
                s["spf"] = "hard"
            elif q == "~":
                s["spf"] = "soft"
            else:
                # +all, ?all, or no explicit all/redirect fallback do not
                # provide a restrictive SPF failure policy.
                s["spf"] = "open"
        n, lower = spf.get("lookups"), spf.get("lookup_lower_bound")
        if spf.get("valid") is False:
            s["spf_lookups"] = None
        elif n is not None:
            s["spf_lookups"] = "exceeded" if n > 10 else "ok"
        elif lower is not None and lower > 10:
            s["spf_lookups"] = "exceeded"       # unresolved includes can only add lookups
        else:
            s["spf_lookups"] = None

    dmarc = raw.get("dmarc") or {}
    if dmarc.get("present") is False:
        s["dmarc"] = "missing"
        s["dmarc_subdomain"] = None
    elif dmarc.get("present"):
        p = str(dmarc.get("policy", "none")).lower()
        sp = str(dmarc.get("subdomain_policy") or p).lower()
        s["dmarc"] = p if p in ("none", "quarantine", "reject") else "none"
        # DMARC sp= defaults to p= when omitted. The checker already parses
        # subdomain_policy; retain the inherited policy explicitly in scoring.
        s["dmarc_subdomain"] = sp if sp in ("none", "quarantine", "reject") else s["dmarc"]

    dkim = raw.get("dkim") or {}
    selectors = (dkim.get("checked_selectors") or {}).values()
    found = [v for v in selectors if v.get("found")]
    if found:
        s["dkim"] = "strong" if any(not v.get("weak") for v in found) else "weak"
    # A guessed selector list that finds no key does NOT prove that the
    # domain does not use DKIM. Selectors are chosen by each signing service;
    # without a selector from a real message header, this check is unknown.

    sts = raw.get("mta_sts") or {}
    if sts.get("present") is False:
        s["mta_sts"] = "missing"
    elif sts.get("present"):
        if sts.get("valid") is False:
            s["mta_sts"] = "invalid"
        elif sts.get("valid") is True or "valid" not in sts:
            mode = sts.get("mode")
            s["mta_sts"] = {"enforce": "enforce", "testing": "testing", "none": "disabled"}.get(mode)

    rpt = raw.get("tls_rpt") or {}
    if rpt.get("present") is not None:
        s["tls_rpt"] = "present" if rpt["present"] else "missing"

    hosts = list((raw.get("mx_tls") or {}).values())
    s["mx_tls"] = _worst("mx_tls", [_tls_version_state(h) for h in hosts])
    s["mx_cert"] = _worst("mx_cert", [h.get("cert_state") for h in hosts if h.get("reachable")])

    dnssec = raw.get("dnssec") or {}
    # Backward compatibility with older raw reports; new reports explicitly
    # call this DNSKEY publication, not a validated DNSSEC chain.
    key_present = dnssec.get("dnskey_present", dnssec.get("signed"))
    if key_present is not None:
        s["dnssec"] = "signed" if key_present else "unsigned"

    dane_hosts = list((raw.get("dane") or {}).values())
    dane_known = [d for d in dane_hosts if d.get("present") is not None]
    if dane_known:
        if any(d.get("present") is False for d in dane_known):
            s["dane"] = "missing"
        elif all(d.get("present") is True for d in dane_known) and all(d.get("validated") is True for d in dane_known):
            s["dane"] = "present"
        # TLSA records without DNSSEC and certificate validation stay unknown;
        # presence alone is not a successful DANE result.

    return normalize_states(s)
