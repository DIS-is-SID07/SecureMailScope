"""Regression tests for check-result reliability and coverage."""
from types import SimpleNamespace

import checks
import scoring


def test_mta_sts_requires_discovery_txt_and_policy(monkeypatch):
    monkeypatch.setattr(checks, "query_txt", lambda name: ["v=STSv1; id=20261212"])
    monkeypatch.setattr(checks, "resolve_public", lambda host, port: "203.0.113.10")
    monkeypatch.setattr(
        checks.requests, "get",
        lambda *a, **k: SimpleNamespace(
            status_code=200,
            text="version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 604800\n",
        ),
    )
    result = checks.check_mta_sts("example.com")
    assert result["present"] is True
    assert result["valid"] is True
    assert result["mode"] == "enforce"


def test_mta_sts_dns_timeout_is_unknown_not_missing(monkeypatch):
    monkeypatch.setattr(checks, "query_txt", lambda name: None)
    result = checks.check_mta_sts("example.com")
    assert result["present"] is None
    assert result["status"] == "dns_error"


def test_mta_sts_policy_fetch_timeout_is_unknown_not_missing(monkeypatch):
    monkeypatch.setattr(checks, "query_txt", lambda name: ["v=STSv1; id=20261212"])
    monkeypatch.setattr(checks, "resolve_public", lambda host, port: "203.0.113.10")

    def timeout(*args, **kwargs):
        raise checks.requests.exceptions.Timeout("timed out")

    monkeypatch.setattr(checks.requests, "get", timeout)
    result = checks.check_mta_sts("example.com")
    assert result["present"] is True
    assert result["valid"] is None
    assert result["status"] == "policy_fetch_error"


def test_invalid_mta_sts_policy_is_a_verified_configuration_problem():
    states = scoring.raw_to_states({
        "mta_sts": {"present": True, "valid": False, "status": "invalid_policy"}
    })
    assert states["mta_sts"] == "invalid"


def test_mta_sts_timeout_remains_unknown():
    states = scoring.raw_to_states({
        "mta_sts": {"present": True, "valid": None, "status": "policy_fetch_error"}
    })
    assert states["mta_sts"] is None


def test_every_mx_host_is_checked(monkeypatch):
    seen_tls = []
    seen_dane = []
    monkeypatch.setattr(checks, "_name_exists", lambda d: True)   # keep the test independent of real DNS
    monkeypatch.setattr(checks, "check_spf", lambda d: {})
    monkeypatch.setattr(checks, "check_dmarc", lambda d: {})
    monkeypatch.setattr(checks, "check_dkim", lambda d, s: {})
    monkeypatch.setattr(checks, "check_mx", lambda d: {
        "present": True, "servers": [(10, "mx1.example.com"), (20, "mx2.example.com"), (30, "mx3.example.com")]
    })
    monkeypatch.setattr(checks, "check_mta_sts", lambda d: {})
    monkeypatch.setattr(checks, "check_tls_rpt", lambda d: {})
    monkeypatch.setattr(checks, "check_dnssec", lambda d: {})

    def tls(host):
        seen_tls.append(host)
        return {"reachable": False, "error": "test timeout"}

    def dane(host):
        seen_dane.append(host)
        return {"present": False, "validated": None}

    monkeypatch.setattr(checks, "check_mx_tls", tls)
    monkeypatch.setattr(checks, "check_dane", dane)
    result = checks.assess_domain("example.com")
    assert set(result["mx_tls"]) == {"mx1.example.com", "mx2.example.com", "mx3.example.com"}
    assert set(result["dane"]) == {"mx1.example.com", "mx2.example.com", "mx3.example.com"}
    assert len(seen_tls) == 3 and len(seen_dane) == 3


def test_unknown_mx_host_prevents_false_all_clear_result():
    states = scoring.raw_to_states({
        "mx_tls": {
            "mx1": {"reachable": True, "starttls": True, "tls_version": "TLSv1.3"},
            "mx2": {"reachable": False, "error": "timeout"},
        }
    })
    assert states["mx_tls"] is None


def test_confirmed_mx_failure_is_reported_even_if_another_host_times_out():
    states = scoring.raw_to_states({
        "mx_tls": {
            "mx1": {"reachable": True, "starttls": False},
            "mx2": {"reachable": False, "error": "timeout"},
        }
    })
    assert states["mx_tls"] == "none"


def test_tlsa_presence_without_validation_is_not_scored_as_dane_success():
    states = scoring.raw_to_states({
        "dane": {"mx1": {"present": True, "validated": None}}
    })
    assert states["dane"] is None


def test_dnskey_presence_is_reported_as_a_signal():
    raw = {"dnssec": {"dnskey_present": True, "chain_validated": None}}
    states = scoring.raw_to_states(raw)
    assert states["dnssec"] == "signed"


def test_domain_with_no_mx_uses_implicit_mx_when_address_exists(monkeypatch):
    monkeypatch.setattr(checks, "_resolve", lambda name, rtype: [] if rtype == "MX" else (["192.0.2.10"] if rtype == "A" else []))
    result = checks.check_mx("example.com")
    assert result["present"] is True
    assert result["implicit_mx"] is True
    assert result["servers"] == [(0, "example.com")]


def test_null_mx_means_domain_explicitly_does_not_accept_mail(monkeypatch):
    null_mx = SimpleNamespace(preference=0, exchange=".")
    monkeypatch.setattr(checks, "_resolve", lambda name, rtype: [null_mx] if rtype == "MX" else [])
    result = checks.check_mx("example.com")
    assert result["present"] is False
    assert result["null_mx"] is True
    assert result["servers"] == []


def test_incomplete_evidence_marks_assessment_as_preliminary():
    ev = scoring.evaluate({"dmarc": "reject"})
    assert ev["assessment_status"] == "incomplete"


def test_complete_evidence_marks_assessment_complete():
    ev = scoring.evaluate({k: scoring.state_names(k)[-1] for k in scoring.CHECK_KEYS})
    assert ev["assessment_status"] == "complete"


def test_mta_sts_none_mode_is_not_scored_as_testing():
    states = scoring.raw_to_states({
        "mta_sts": {"present": True, "valid": True, "mode": "none"}
    })
    assert states["mta_sts"] == "disabled"


def test_mta_sts_redirect_is_invalid_and_not_followed(monkeypatch):
    monkeypatch.setattr(checks, "query_txt", lambda name: ["v=STSv1; id=20261212"])
    monkeypatch.setattr(checks, "resolve_public", lambda host, port: "203.0.113.10")
    monkeypatch.setattr(checks.requests, "get", lambda *a, **k: SimpleNamespace(status_code=302, text=""))
    result = checks.check_mta_sts("example.com")
    assert result["valid"] is False
    assert result["status"] == "policy_redirect"


def test_mta_sts_policy_mx_patterns_cover_exact_and_wildcard_hosts():
    policy = {"valid": True, "mx": ["mx.example.com", "*.mail.example.net"]}
    mx = {"servers": [(10, "mx.example.com"), (20, "in.mail.example.net"),
                       (30, "backup.other.example.org")]}
    result = checks.correlate_mta_sts_mx(policy, mx)
    assert result["mx_hosts_matched"] == ["mx.example.com", "in.mail.example.net"]
    assert result["mx_hosts_unmatched"] == ["backup.other.example.org"]
    assert result["mx_coverage"] == "incomplete"


def test_mta_sts_wildcard_does_not_match_apex_domain():
    assert not checks._mta_sts_mx_pattern_matches("*.example.com", "example.com")
    assert checks._mta_sts_mx_pattern_matches("*.example.com", "mx.example.com")


def test_mta_sts_mx_correlation_does_not_change_invalid_policy():
    policy = {"valid": False, "status": "invalid_policy"}
    assert checks.correlate_mta_sts_mx(policy, {"servers": []}) == policy


def test_dane_note_does_not_claim_tlsa_when_records_are_absent(monkeypatch):
    monkeypatch.setattr(checks, "_resolve", lambda *args: [])
    result = checks.check_dane("mx.example.com")
    assert result["present"] is False
    assert "No TLSA records" in result["note"]
    assert "publication detected" not in result["note"]
