"""Run with:  pytest -q   (from inside this folder)"""
import scoring
import checks

BEST = {k: scoring.state_names(k)[-1] for k in scoring.CHECK_KEYS}
WORST = {k: scoring.state_names(k)[0] for k in scoring.CHECK_KEYS}


def test_perfect_config_scores_100():
    ev = scoring.evaluate(BEST)
    assert ev["score"] == 100 and ev["tier"] == "low" and ev["confidence"] == 100
    assert ev["findings"] == []


def test_worst_config_is_high_risk():
    ev = scoring.evaluate(WORST)
    assert ev["score"] < 20 and ev["tier"] == "high"


def test_unknown_is_not_a_failure():
    states = dict(BEST, dkim=None, mx_tls=None, mx_cert=None, dane=None)
    ev = scoring.evaluate(states)
    assert ev["score"] == 100                      # unknowns excluded, not penalized
    assert ev["confidence"] < 100
    assert "MX TLS version" not in ev["unverified"]  # bonus diagnostic only


def test_all_unknown_gives_no_score():
    ev = scoring.evaluate({})
    assert ev["score"] is None and ev["confidence"] == 0


def test_weak_is_not_missing():
    ev = scoring.evaluate(dict(BEST, dmarc="none"))
    issues = " ".join(f["issue"] for f in ev["findings"])
    assert "monitor-only" in issues and "No DMARC" not in issues


def test_dependent_checks_cleared():
    s = scoring.normalize_states({"spf": "missing", "spf_lookups": "ok", "dmarc": "missing"})
    assert s["spf_lookups"] is None


def test_raw_to_states_end_to_end():
    raw = {
        "spf": {"present": True, "all_qualifier": "+", "lookups": 12},
        "dmarc": {"present": True, "policy": "reject", "subdomain_policy": "quarantine", "pct": "50"},
        "dkim": {"checked_selectors": {"google": {"found": True, "weak": True}}},
        "mta_sts": {"present": True, "mode": "testing"},
        "tls_rpt": {"present": False},
        "mx_tls": {"mx1": {"reachable": False}},
        "dnssec": {"signed": True},
        "dane": {"mx1": {"present": None}},
    }
    s = scoring.raw_to_states(raw)
    assert (s["spf"], s["spf_lookups"], s["dmarc"], s["dmarc_subdomain"]) == ("open", "exceeded", "reject", "quarantine")
    assert (s["dkim"], s["mta_sts"], s["tls_rpt"], s["dnssec"]) == ("weak", "testing", "missing", "signed")
    assert s["mx_tls"] is None and s["dane"] is None


def test_worst_mx_host_wins():
    raw = {"mx_tls": {"a": {"reachable": True, "starttls": True, "tls_version": "TLSv1.3", "cert_state": "valid"},
                      "b": {"reachable": True, "starttls": True, "tls_version": "TLSv1.0", "cert_state": "invalid"}}}
    s = scoring.raw_to_states(raw)
    assert s["mx_tls"] == "old" and s["mx_cert"] == "invalid"


def test_state_vector_length_and_unknown_code():
    v = scoring.states_to_vector({"spf": "hard"})
    assert len(v) == len(scoring.CHECK_KEYS) and v[0] == 4 and v[1] == -1


def test_public_ip_guard():
    assert not checks.is_public_ip("127.0.0.1")
    assert not checks.is_public_ip("10.0.0.5")
    assert not checks.is_public_ip("169.254.169.254")
    assert not checks.is_public_ip("::1")
    assert checks.is_public_ip("8.8.8.8")


def test_domain_validation():
    assert checks.validate_domain("https://Example.COM/path") == "example.com"
    for bad in ["localhost", "bad domain.com", "", "a..com"]:
        try:
            checks.validate_domain(bad)
            assert False, bad
        except ValueError:
            pass


def test_dkim_selector_from_headers():
    hdr = "DKIM-Signature: v=1; a=rsa-sha256; d=example.com;\r\n\ts=selector1; h=from:to\r\nSubject: hi"
    assert checks.selectors_from_headers(hdr) == ["selector1"]


def test_guessed_dkim_selectors_not_found_means_unknown():
    raw = {"dkim": {"checked_selectors": {"google": {"found": False}, "selector1": {"found": False}}}}
    assert scoring.raw_to_states(raw)["dkim"] is None


def test_dmarc_pct_is_not_a_scored_feature():
    raw = {"dmarc": {"present": True, "policy": "reject", "pct": "10"}}
    states = scoring.raw_to_states(raw)
    assert "dmarc_pct" not in states
    assert states["dmarc"] == "reject" and states["dmarc_subdomain"] == "reject"


def test_ml_is_not_used_as_official_score(monkeypatch):
    import ai_layer
    monkeypatch.setattr(ai_layer, "model_available", lambda: True)
    monkeypatch.setattr(ai_layer, "model_predict", lambda states: (38, "high"))
    raw = {"domain": "example.com", "dmarc": {"present": True, "policy": "none"}}
    report = ai_layer.build_report(raw, scorer="model")
    assert report["score"] == report["rule_score"]
    assert report["ml_score"] == 38
    assert report["scorer"] == "rules (official) + ML (experimental)"


def test_mx_tls_and_certificate_are_bonus_only_and_do_not_reduce_score_or_coverage():
    baseline = scoring.evaluate(dict(BEST, mx_tls=None, mx_cert=None))
    with_mx_failures = scoring.evaluate(dict(BEST, mx_tls="old", mx_cert="invalid"))
    assert with_mx_failures["score"] == baseline["score"] == 100
    assert with_mx_failures["confidence"] == baseline["confidence"] == 100
    assert with_mx_failures["assessment_status"] == "complete"
    assert not any(f["check"] in {"mx_tls", "mx_cert"} for f in with_mx_failures["findings"])
    assert {d["check"] for d in with_mx_failures["diagnostics"]} == {"mx_tls", "mx_cert"}
    roles = {c["key"]: c.get("role") for c in with_mx_failures["checks"]}
    assert roles["mx_tls"] == roles["mx_cert"] == "bonus"


def test_unavailable_mx_bonus_checks_do_not_appear_as_unverified():
    ev = scoring.evaluate(dict(BEST, mx_tls=None, mx_cert=None))
    assert "MX TLS version" not in ev["unverified"]
    assert "MX certificate" not in ev["unverified"]


def test_healthy_mx_diagnostics_do_not_create_warnings():
    ev = scoring.evaluate(dict(BEST, mx_tls="tls13", mx_cert="valid"))
    assert ev["diagnostics"] == []
    assert ev["score"] == 100


def test_ml_feature_vector_excludes_bonus_mx_checks():
    assert "mx_tls" not in scoring.MODEL_FEATURE_KEYS
    assert "mx_cert" not in scoring.MODEL_FEATURE_KEYS
    assert len(scoring.model_states_to_vector(BEST)) == len(scoring.MODEL_FEATURE_KEYS)
    baseline = scoring.model_states_to_vector(dict(BEST, mx_tls="none", mx_cert="invalid"))
    healthy = scoring.model_states_to_vector(dict(BEST, mx_tls="tls13", mx_cert="valid"))
    assert baseline == healthy


def test_official_rubric_weights_total_100_and_advanced_dns_are_bonus():
    assert scoring.TOTAL_WEIGHT == 100
    assert scoring.SPEC["spf"][1] == 20
    assert scoring.SPEC["spf_lookups"][1] == 5
    assert scoring.SPEC["dmarc"][1] == 21
    assert scoring.SPEC["dmarc_subdomain"][1] == 9
    assert scoring.SPEC["dkim"][1] == 20
    assert scoring.SPEC["mta_sts"][1] == 20
    assert scoring.SPEC["tls_rpt"][1] == 5
    assert scoring.SPEC["dnssec"][1] == scoring.SPEC["dane"][1] == 0


def test_dmarc_subdomain_policy_inherits_main_policy_when_sp_absent():
    states = scoring.raw_to_states({"dmarc": {"present": True, "policy": "reject"}})
    assert states["dmarc"] == "reject"
    assert states["dmarc_subdomain"] == "reject"


def test_dmarc_main_and_subdomain_policies_are_scored_separately():
    states = dict(BEST, dmarc="none", dmarc_subdomain="quarantine")
    ev = scoring.evaluate(states)
    rows = {row["key"]: row for row in ev["checks"]}
    assert rows["dmarc"]["earned"] == 5.2
    assert rows["dmarc_subdomain"]["earned"] == 6.8


def test_dnssec_and_dane_are_bonus_indicators_not_score_or_coverage():
    baseline = scoring.evaluate(dict(BEST, dnssec="unsigned", dane="missing"))
    changed = scoring.evaluate(dict(BEST, dnssec="signed", dane="present"))
    assert baseline["score"] == changed["score"] == 100
    assert baseline["confidence"] == changed["confidence"] == 100
    assert baseline["assessment_status"] == changed["assessment_status"] == "complete"
