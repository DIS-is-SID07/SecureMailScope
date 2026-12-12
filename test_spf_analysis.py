"""Focused tests for the SPF posture analyzer (RFC 7208-oriented subset)."""
import checks
import scoring


def test_redirect_is_followed_for_effective_all_policy(monkeypatch):
    records = {
        "example.com": ["v=spf1 redirect=_spf.example.net"],
        "_spf.example.net": ["v=spf1 ip4:192.0.2.0/24 -all"],
    }
    monkeypatch.setattr(checks, "query_txt", lambda name: records.get(name, []))
    result = checks.check_spf("example.com")
    assert result["valid"] is True
    assert result["redirect_target"] == "_spf.example.net"
    assert result["all_qualifier"] == "-"
    assert result["lookups"] == 1  # redirect term; target has no DNS-querying terms


def test_include_lookup_count_is_recursive(monkeypatch):
    records = {
        "example.com": ["v=spf1 include:_spf.example.net -all"],
        "_spf.example.net": ["v=spf1 a mx -all"],
    }
    monkeypatch.setattr(checks, "query_txt", lambda name: records.get(name, []))
    monkeypatch.setattr(checks, "_resolve", lambda name, rtype: ["mx1", "mx2"] if rtype == "MX" else [])
    result = checks.check_spf("example.com")
    # include(1) + child a(1) + mx term(1) + two MX RRs(2)
    assert result["lookups"] == 5
    assert result["lookup_count_complete"] is True


def test_multiple_spf_records_are_invalid(monkeypatch):
    monkeypatch.setattr(checks, "query_txt", lambda name: [
        "v=spf1 -all", "v=spf1 ~all"
    ])
    result = checks.check_spf("example.com")
    assert result["present"] is True
    assert result["valid"] is False
    assert scoring.raw_to_states({"spf": result})["spf"] == "invalid"


def test_invalid_spf_mechanism_syntax_is_detected(monkeypatch):
    monkeypatch.setattr(checks, "query_txt", lambda name: ["v=spf1 ip4:not-an-ip -all"])
    result = checks.check_spf("example.com")
    assert result["valid"] is False
    assert "invalid syntax for ip4" in " ".join(result["spf_errors"])


def test_unknown_macro_target_marks_count_incomplete(monkeypatch):
    monkeypatch.setattr(checks, "query_txt", lambda name: ["v=spf1 include:%{d}.spf.example -all"])
    result = checks.check_spf("example.com")
    assert result["valid"] is True
    assert result["lookups"] is None
    assert result["lookup_count_complete"] is False


def test_spf_without_all_or_redirect_is_open(monkeypatch):
    monkeypatch.setattr(checks, "query_txt", lambda name: ["v=spf1 ip4:192.0.2.1"])
    result = checks.check_spf("example.com")
    states = scoring.raw_to_states({"spf": result})
    assert states["spf"] == "open"


def test_redirect_ignored_when_all_mechanism_is_present(monkeypatch):
    calls = []
    def fake_query(name):
        calls.append(name)
        return ["v=spf1 -all redirect=_spf.example.net"]
    monkeypatch.setattr(checks, "query_txt", fake_query)
    result = checks.check_spf("example.com")
    assert result["valid"] is True
    assert result["lookups"] == 0
    assert calls == ["example.com"]


def test_dns_timeout_in_nested_include_is_unknown_not_invalid(monkeypatch):
    def fake_query(name):
        if name == "example.com":
            return ["v=spf1 include:_spf.example.net -all"]
        return None
    monkeypatch.setattr(checks, "query_txt", fake_query)
    result = checks.check_spf("example.com")
    assert result["valid"] is True
    assert result["lookups"] is None
    assert result["lookup_count_complete"] is False
