"""Regression tests for the bugs found in the Revision 5.1 review (5.2 fixes).

The DKIM tests use a throw-away TEST-ONLY RSA key embedded below; it protects nothing.
"""
import threading
import time

import dkim
import dns.exception
import dns.resolver
import pytest

import ai_layer
import checks
import email_analyzer as ea
import scoring

TEST_PRIVATE_KEY = b"""-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDaUILLTnhx/Cuc
H6Uxh7o0ph0ZNXXDvvGrDhUKZdkhZGfTNYSHIF36zra81dbVg5QdUUW1+L/JHTNh
vVr6DRW97hNyPdhalmLCbeKJzICAhIH4hPQJsVoJY1Pq516pGB6Kp3JOzzm2OUnx
7lBIm3BzUgj6JF5ZzVlM2ofe9M8DOFMtagK7f1otNHte+ymtR0zXUW3N7nU41mvR
1lASX1Qss61L98f4uhniUuufqt5eUmLEUdQ2MTY9ZGKqq+2PVl4vYyhtnMge9lOI
jrXPL6JruP/pjrT3PPiwgrkihKrpzVT4SDTT5FYOE/ZQxGFy8UrcIdHoBNUSXDzf
Ws+lnX2XAgMBAAECggEANVSMlvCc4K9q0dEzMAXJeXoIyrMyCPbYn2Ipxqf5ojwe
VsyQitffzVh48GlGeVMSuBS19E2HQDBXcG1qz4GpyYNikbpE42AwUPG58NKZo4t7
GoQT/1gpN/jhM5WAnMsNDu73sAPUQ8z74NNIHmyGTE2CbuS6fbJ5uZn6rf7coRrK
Q8QGf9wkO+cakMe2GZvR2SCarZXfeEFYoKCkPYvkRrcBlH89Jx5iAQS6iFwRnwrF
ISrFwJzCjCJtWrsxGp666rWPpg1isyjRZIA6NmuV4hXYZElvWwKg3kfKfeKUWvBn
VUrfj9YabZlsFMG0KrIFJDimOBKUS5ZYK2lvS/g/0QKBgQDxd/BgH2gYd+xpBVdK
GTo7R/XaEr82fmlq6yGPvBrjLL2YOhuWNH2EXsgeCr2X80aw+NngkR5ySIenKnDJ
G0csw4E1+LTZMpAWT1dK8gEGz+GeZK7f52T9zCk7HwsUaoD96LZrDm7g6/3PDsRx
zaAKk4fG9n2Z6hu/4SLhW/ceZwKBgQDnc9yIQE+jP9+zwI7/6fw9QUC7bLHAK1h/
YOa1MEegWJWI79np0c3U8yLfN8XFVUCatqiSeOxepHA6oYGr0OUW5vIl0wiXAcU4
0CII40cVnx+so+w05uBSL4S10U/E1Fbt76QhsRee/Czptypmbs+OAnRo+NrpWN5q
FIYIeULJUQKBgQDcl6SqO6beS5hW7QEseVWAWKIaAexbPSrS+VFkvQSXKwVdryAK
nZNZPTl2cHt5+E5JWF260PhOkUIUDiqRHnFsTIKbKsUUcyO8rejiV6lmbrz/9Zzo
gbz6OuwjzZ1SnmWPEGyt6raSliT9ZtFB4gbmApcUxZRC6uNE7MjvthNQ2wKBgGwJ
QfR7iHDcPNBL3rQIBUyWa9/Qobvgv8NdePM0YQqwrsQnqSEiZKC1CR8GipNM8wYE
ovUT6slWmmhTwRJxRK4HCRqswgKyuduGE4zwgdrO1tsf/P7Ikgbq1ViFJmXq89TG
mmd7oVn9vf0uGWWM7ecMsEfbeVuYtuDvSY0lBQ6xAoGAaByhti6wnHpvhHx2FMVy
Al9Y2biXW7EIt1B/q3HlsEGJ9GtzBq03Smy9me+1W/tx+mtSNNTjquouuwjFg5+k
j5yzaSv2+p2M+CFTyfNyuJS4WmqndwS31Zt3CVgX3PR6zbyNztheTA1KFRD7OnBZ
2CvupYkp//JQ0iSBCwRXEPE=
-----END PRIVATE KEY-----
"""
TEST_PUBLIC_B64 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2lCCy054cfwrnB+lMYe6NKYdGTV1w77xqw4VCmXZIWRn0zWEhyBd+s62vNXW1YOUHVFFtfi/yR0zYb1a+g0Vve4Tcj3YWpZiwm3iicyAgISB+IT0CbFaCWNT6udeqRgeiqdyTs85tjlJ8e5QSJtwc1II+iReWc1ZTNqH3vTPAzhTLWoCu39aLTR7XvsprUdM11Ftze51ONZr0dZQEl9ULLOtS/fH+LoZ4lLrn6reXlJixFHUNjE2PWRiqqvtj1ZeL2MobZzIHvZTiI61zy+ia7j/6Y609zz4sIK5IoSq6c1U+Eg00+RWDhP2UMRhcvFK3CHR6ATVElw831rPpZ19lwIDAQAB"

MSG = (b"From: Alice <alice@signer.example>\r\nTo: bob@example.org\r\nSubject: Quarterly report\r\n"
       b"Date: Mon, 1 Jan 2026 10:00:00 +0000\r\nMessage-ID: <1@signer.example>\r\n\r\n"
       b"Hello Bob,\r\nThe numbers are attached.\r\n")
SIGNED = dkim.sign(MSG, b"sel1", b"signer.example", TEST_PRIVATE_KEY,
                   include_headers=[b"from", b"to", b"subject", b"date"]) + MSG


def good_dns(name):
    return f"v=DKIM1; k=rsa; p={TEST_PUBLIC_B64}".encode()


def dns_timeout(name):
    raise TimeoutError("dns timeout")


def status(data, lookup=good_dns):
    return ea.verify_dkim_signatures(data, dns_lookup=lookup)["status"]


# ---------------- Fix 1: DKIM verification of real signatures ----------------

def test_genuine_signature_passes():
    assert status(SIGNED) == "pass"


def test_lf_only_line_endings_still_verify():
    assert status(SIGNED.replace(b"\r\n", b"\n")) == "pass"


def test_body_tampered_after_signing_is_a_failure_not_unknown():
    assert status(SIGNED.replace(b"The numbers", b"Send money")) == "fail"


def test_header_tampered_is_a_failure():
    assert status(SIGNED.replace(b"Quarterly", b"URGENT")) == "fail"


def test_wrong_key_in_dns_is_a_failure():
    other = "v=DKIM1; k=rsa; p=" + "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + "A" * 340
    assert status(SIGNED, lambda n: other.encode()) in ("fail", "unknown")


def test_dns_timeout_stays_unknown_even_if_message_was_tampered():
    assert status(SIGNED, dns_timeout) == "unknown"
    assert status(SIGNED.replace(b"The numbers", b"Send money"), dns_timeout) == "unknown"


# ---------------- Fake DNS helpers ----------------

class TXT:
    def __init__(self, s):
        self.strings = [s.encode()]


class MXRec:
    def __init__(self, pref, host):
        self.preference, self.exchange = pref, host


def install_dns(monkeypatch, zone, timeouts=(), log=None):
    """zone: {(name, rtype): [records]}. Anything else is NXDOMAIN; names in `timeouts` time out."""
    def query(name, rtype, server):
        name = name.rstrip(".").lower()
        if log is not None:
            log.append((name, rtype))
        if name in timeouts:
            raise dns.exception.Timeout()
        if (name, rtype) in zone:
            return zone[(name, rtype)]
        if any(n == name or n.endswith("." + name) for n, _ in zone):
            raise dns.resolver.NoAnswer()          # name exists, record type doesn't
        raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(checks, "_dns_query_server", query)
    monkeypatch.setattr(checks, "_dns_resolver_candidates", lambda: ["fake"])


# ---------------- Fix 2: DMARC policy discovery for subdomains ----------------

def test_subdomain_inherits_parent_dmarc(monkeypatch):
    install_dns(monkeypatch, {("_dmarc.example.com", "TXT"): [TXT("v=DMARC1; p=reject")]})
    r = checks.check_dmarc("sub.example.com")
    assert r["present"] is True and r["inherited"] and r["policy_domain"] == "example.com"
    assert r["policy"] == "reject"
    assert scoring.raw_to_states({"dmarc": r})["dmarc"] == "reject"


def test_parent_sp_tag_governs_the_subdomain(monkeypatch):
    install_dns(monkeypatch, {("_dmarc.example.com", "TXT"): [TXT("v=DMARC1; p=reject; sp=none")]})
    r = checks.check_dmarc("mail.example.com")
    assert r["policy"] == "none" and r["record_policy"] == "reject"


def test_own_record_wins_over_parent(monkeypatch):
    install_dns(monkeypatch, {("_dmarc.example.com", "TXT"): [TXT("v=DMARC1; p=none")],
                              ("_dmarc.sub.example.com", "TXT"): [TXT("v=DMARC1; p=reject")]})
    r = checks.check_dmarc("sub.example.com")
    assert r["inherited"] is False and r["policy"] == "reject"


def test_no_record_anywhere_is_missing_and_tld_is_never_queried(monkeypatch):
    log = []
    install_dns(monkeypatch, {}, log=log)
    assert checks.check_dmarc("a.b.example.com") == {"present": False}
    queried = {n for n, _ in log}
    assert "_dmarc.com" not in queried and "_dmarc.example.com" in queried and len(queried) <= 8


def test_dns_failure_before_a_record_is_unknown_not_missing_or_inherited(monkeypatch):
    install_dns(monkeypatch, {("_dmarc.example.com", "TXT"): [TXT("v=DMARC1; p=reject")]},
                timeouts=("_dmarc.sub.example.com",))
    assert checks.check_dmarc("sub.example.com") == {"present": None}


# ---------------- Fix 3: domains that do not exist ----------------

def test_name_exists_distinguishes_nxdomain_from_nodata_and_failure(monkeypatch):
    install_dns(monkeypatch, {("mailonly.example", "MX"): [MXRec(10, "mx.example.")]})
    assert checks._name_exists("mailonly.example") is True          # no A record, but the name exists
    assert checks._name_exists("typo-domain.example") is False
    install_dns(monkeypatch, {}, timeouts=("flaky.example",))
    assert checks._name_exists("flaky.example") is None


def test_nonexistent_domain_gets_a_clear_report_not_a_zero_score(monkeypatch):
    install_dns(monkeypatch, {})
    raw = checks.assess_domain("exampel-typo.com")
    assert raw["domain_exists"] is False and "spf" not in raw
    report = ai_layer.build_report(raw)
    assert report["score"] is None and "does not exist" in report["summary"]
    assert any("NXDOMAIN" in n for n in report["notes"])


def test_inherited_dmarc_is_explained_in_the_report(monkeypatch):
    raw = {"domain": "sub.example.com", "domain_exists": True,
           "dmarc": {"present": True, "inherited": True, "policy_domain": "example.com", "policy": "reject",
                     "subdomain_policy": "reject"}}
    assert any("parent domain example.com" in i for i in ai_layer.build_report(raw)["info"])


# ---------------- Fix 4: concurrent scans keep separate diagnostics ----------------

def test_concurrent_assessments_do_not_share_dns_diagnostics(monkeypatch):
    zone = {("a.com", "TXT"): [TXT("v=spf1 -all")], ("b.com", "TXT"): [TXT("v=spf1 -all")],
            ("a.com", "MX"): [MXRec(10, "mx.a.com.")], ("b.com", "MX"): [MXRec(10, "mx.b.com.")]}

    def query(name, rtype, server):
        time.sleep(0.01)
        name = name.rstrip(".").lower()
        if name == "_dmarc.a.com":
            raise dns.exception.Timeout()               # only a.com has a DNS problem
        if (name, rtype) in zone:
            return zone[(name, rtype)]
        if name in ("a.com", "b.com"):
            raise dns.resolver.NoAnswer()
        raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(checks, "_dns_query_server", query)
    monkeypatch.setattr(checks, "_dns_resolver_candidates", lambda: ["fake"])
    monkeypatch.setattr(checks, "check_mx_tls", lambda h: {"reachable": False})
    monkeypatch.setattr(checks, "check_mta_sts", lambda d: {"present": None})

    out = {}
    threads = [threading.Thread(target=lambda d=d: out.__setitem__(d, checks.assess_domain(d))) for d in ("a.com", "b.com")]
    [t.start() for t in threads]
    [t.join() for t in threads]
    names_a = {x["name"] for x in out["a.com"]["dns_diagnostics"]}
    names_b = {x["name"] for x in out["b.com"]["dns_diagnostics"]}
    assert "_dmarc.a.com" in names_a and not any("a.com" in n for n in names_b)


# ---------------- Fix 5: SPF lookup limit with an unresolved include ----------------

def test_spf_over_limit_is_exceeded_even_if_one_include_cannot_be_resolved(monkeypatch):
    includes = " ".join(f"include:i{n}.net" for n in range(11))
    zone = {("big.com", "TXT"): [TXT(f"v=spf1 {includes} -all")]}
    for n in range(10):
        zone[(f"i{n}.net", "TXT")] = [TXT("v=spf1 ip4:1.2.3.4 -all")]
    install_dns(monkeypatch, zone, timeouts=("i10.net",))
    spf = checks.check_spf("big.com")
    assert spf["lookups"] is None and spf["lookup_lower_bound"] >= 11
    assert scoring.raw_to_states({"spf": spf})["spf_lookups"] == "exceeded"


def test_spf_under_limit_with_unresolved_include_stays_unknown(monkeypatch):
    zone = {("small.com", "TXT"): [TXT("v=spf1 include:flaky.net -all")]}
    install_dns(monkeypatch, zone, timeouts=("flaky.net",))
    assert scoring.raw_to_states({"spf": checks.check_spf("small.com")})["spf_lookups"] is None
