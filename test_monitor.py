"""Run with:  pytest -q"""
import json
import monitor


def raw(policy="reject", mx_known=False):
    return {"domain": "ex.com",
            "spf": {"present": True, "all_qualifier": "-", "lookups": 3},
            "dmarc": {"present": True, "policy": policy, "pct": "100"},
            "dkim": {"checked_selectors": {"g": {"found": True, "weak": False}}},
            "mta_sts": {"present": True, "mode": "enforce"},
            "tls_rpt": {"present": True},
            "mx_tls": {"m": {"reachable": False}},
            "dnssec": {"signed": True}, "dane": {"m": {"present": True}}}


def db(tmp_path):
    return monitor.connect(tmp_path / "t.db")


def test_first_scan_is_baseline_without_alerts(tmp_path):
    conn = db(tmp_path)
    r = monitor.scan_domain(conn, "ex.com", lambda d: raw(), confirm_delay=None)
    assert r["first_scan"] and r["alerts"] == []


def test_regression_creates_high_alert(tmp_path):
    conn = db(tmp_path)
    monitor.scan_domain(conn, "ex.com", lambda d: raw("reject"), confirm_delay=None)
    r = monitor.scan_domain(conn, "ex.com", lambda d: raw("none"), confirm_delay=0, sleep=lambda s: None)
    msgs = [m for _, m in r["alerts"]]
    assert any("DMARC regressed: reject -> none" in m for m in msgs)
    assert any(sev == "high" for sev, _ in r["alerts"])
    assert len(monitor.recent_alerts(conn, "ex.com")) == len(r["alerts"])


def test_transient_blip_is_filtered_by_recheck(tmp_path):
    conn = db(tmp_path)
    monitor.scan_domain(conn, "ex.com", lambda d: raw("reject"), confirm_delay=None)
    answers = iter([raw("none"), raw("reject")])           # bad first, fine on re-check
    r = monitor.scan_domain(conn, "ex.com", lambda d: next(answers), confirm_delay=0, sleep=lambda s: None)
    assert r["alerts"] == []


def test_improvement_is_info_only_and_not_pushed(tmp_path, monkeypatch):
    conn = db(tmp_path)
    monitor.scan_domain(conn, "ex.com", lambda d: raw("none"), confirm_delay=None)
    r = monitor.scan_domain(conn, "ex.com", lambda d: raw("reject"), confirm_delay=0, sleep=lambda s: None)
    assert r["alerts"] and all(sev == "info" for sev, _ in r["alerts"])
    sent = []
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "http://example.invalid/hook")
    monkeypatch.setattr(monitor.requests, "post", lambda *a, **k: sent.append(a))
    monitor.notify("ex.com", r["alerts"], log=lambda *_: None)
    assert sent == []


def test_regression_is_pushed_to_webhook(tmp_path, monkeypatch):
    sent = []
    class Resp:
        def raise_for_status(self): pass
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "http://example.invalid/hook")
    monkeypatch.setattr(monitor.requests, "post", lambda url, json=None, timeout=0: sent.append((url, json)) or Resp())
    monitor.notify("ex.com", [("high", "DMARC regressed: reject -> none")], log=lambda *_: None)
    assert sent and "DMARC regressed" in sent[0][1]["text"]


def test_scan_with_no_results_is_not_stored(tmp_path):
    conn = db(tmp_path)
    r = monitor.scan_domain(conn, "ex.com", lambda d: {"domain": d}, confirm_delay=None)
    assert "skipped" in r and monitor.latest_scan(conn, "ex.com") is None


def test_unknown_after_known_is_not_a_change():
    a = {"mx_tls": "tls13"}; b = {"mx_tls": None}
    assert monitor.detect_changes(a, b, 90, 90) == []


def test_score_drop_alert():
    assert any("Score dropped" in m for _, m in monitor.detect_changes({}, {}, 95, 80))


def test_watchlist_validation_and_scan_all(tmp_path):
    conn = db(tmp_path)
    assert monitor.add_domain(conn, "https://Ex.com/x") == "ex.com"
    try:
        monitor.add_domain(conn, "localhost"); assert False
    except ValueError:
        pass
    out = []
    monitor.scan_all(conn, lambda d: raw(), confirm_delay=None, log=out.append)
    assert any("baseline" in line for line in out)
