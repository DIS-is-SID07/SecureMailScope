"""Run with:  pytest -q"""
import json
import calibrate
import ai_layer
import generate_training_data as gen
import random
import scoring


def fake_raw(domain, i):
    return {"domain": domain, "mx": {"present": i % 5 != 0, "servers": [(10, "mx." + domain)], "implicit_mx": False},
            "spf": {"present": True, "all_qualifier": "-" if i % 2 else "~", "lookups": 3},
            "dmarc": {"present": i % 3 != 0, "policy": ["none", "quarantine", "reject"][i % 3], "pct": "100"},
            "dkim": {"checked_selectors": {"g": {"found": False}}},
            "mta_sts": {"present": i % 4 == 0, "mode": "enforce"}, "tls_rpt": {"present": i % 4 == 0},
            "mx_tls": {}, "dnssec": {"signed": i % 7 == 0}, "dane": {"mx": {"present": False}}}


def setup(tmp_path, n=30):
    lines = ["# comment", "rank,domain"] + [f"{i + 1},site{i}.com" for i in range(n)] + ["not a domain", "site0.com"]
    f = tmp_path / "domains.csv"
    f.write_text("\n".join(lines))
    return calibrate.load_domains(f), {f"site{i}.com": i for i in range(n)}


def test_load_domains_handles_tranco_format_and_dedupes(tmp_path):
    domains, _ = setup(tmp_path)
    assert len(domains) == 30 and domains[0] == ("site0.com", 1)
    assert len(calibrate.load_domains(tmp_path / "domains.csv", limit=5)) == 5


def test_scan_writes_resumes_and_retries_errors(tmp_path):
    domains, idx = setup(tmp_path)
    out = tmp_path / "scans.jsonl"
    failed = {"once": True}

    def assess(d):
        if d == "site3.com" and failed["once"]:
            failed["once"] = False
            raise RuntimeError("boom")
        return fake_raw(d, idx[d])

    calibrate.scan(domains, out, workers=4, assess=assess, log=lambda *_: None)
    recs = calibrate.load_records(out)
    assert len(recs) == 30 and "error" in recs["site3.com"]
    calls = []
    calibrate.scan(domains, out, workers=4, assess=lambda d: calls.append(d) or fake_raw(d, idx[d]), log=lambda *_: None)
    assert calls == ["site3.com"]                                  # only the failed one is retried
    assert "raw" in calibrate.load_records(out)["site3.com"]


def test_analyze_filters_no_mail_and_writes_outputs(tmp_path):
    domains, idx = setup(tmp_path)
    out = tmp_path / "scans.jsonl"
    calibrate.scan(domains, out, assess=lambda d: fake_raw(d, idx[d]), log=lambda *_: None)
    res = calibrate.analyze(out, tmp_path, log=lambda *_: None)
    assert res["excluded"]["no_mail"] == 6 and res["n"] == 24           # i % 5 == 0 -> 6 of 30
    report = (tmp_path / "calibration_report.md").read_text()
    assert "Score distribution" in report and "DNSKEY" in report
    ref = json.loads((tmp_path / "reference_scores.json").read_text())
    assert ref["n"] == 24 and ref["scores"] == sorted(ref["scores"])
    assert (tmp_path / "domain_states.csv").read_text().count("\n") == 25


def test_rarely_adopted_heavy_check_is_flagged(tmp_path):
    domains, idx = setup(tmp_path)
    out = tmp_path / "scans.jsonl"
    calibrate.scan(domains, out, assess=lambda d: fake_raw(d, idx[d]), log=lambda *_: None)
    res = calibrate.analyze(out, tmp_path, log=lambda *_: None)
    assert any("MTA-STS" in f for f in res["flags"])                    # only 1 in 4 have it, weight 20


def test_percentile_uses_reference(tmp_path, monkeypatch):
    ref = tmp_path / "ref.json"
    ref.write_text(json.dumps({"scores": [10, 20, 30, 40, 50, 60, 70, 80, 90, 100], "created": "2026-01-01"}))
    monkeypatch.setattr(ai_layer, "REF_PATH", ref)
    assert ai_layer.percentile(55)["percent"] == 50
    assert ai_layer.percentile(100)["percent"] == 95
    monkeypatch.setattr(ai_layer, "REF_PATH", tmp_path / "missing.json")
    assert ai_layer.percentile(55) is None


def test_generator_can_resample_real_states(tmp_path):
    domains, idx = setup(tmp_path)
    out = tmp_path / "scans.jsonl"
    calibrate.scan(domains, out, assess=lambda d: fake_raw(d, idx[d]), log=lambda *_: None)
    pool = calibrate.load_states(out)
    assert len(pool) == 24
    rng = random.Random(1)
    rows = [gen.make_row(rng, 0, pool, real_fraction=1.0) for _ in range(50)]
    keys = scoring.MODEL_FEATURE_KEYS
    real_vectors = {tuple(scoring.model_states_to_vector(s)) for s in pool}
    assert all(tuple(r[k] for k in keys) in real_vectors for r in rows)
    mixed = [gen.make_row(rng, 0, pool, real_fraction=0.0) for _ in range(5)]
    assert len(mixed) == 5


def test_dkim_is_never_flagged_because_it_is_measurement_limited(tmp_path):
    domains, idx = setup(tmp_path)
    out = tmp_path / "scans.jsonl"
    calibrate.scan(domains, out, assess=lambda d: fake_raw(d, idx[d]), log=lambda *_: None)
    res = calibrate.analyze(out, tmp_path, log=lambda *_: None)
    assert not any("DKIM" in f for f in res["flags"])
    assert "measurement-limited" in (tmp_path / "calibration_report.md").read_text()


def test_implicit_mx_domains_are_not_treated_as_mail_domains(tmp_path):
    rec = {"domain": "web.example", "raw": dict(fake_raw("web.example", 1), mx={"present": True, "servers": [(0, "web.example")], "implicit_mx": True})}
    assert calibrate.usable_evaluation(rec) == (None, "no_mail")
    rec["raw"]["mx"]["implicit_mx"] = False
    assert calibrate.usable_evaluation(rec)[0] is not None


def test_nonexistent_domains_are_excluded(tmp_path):
    rec = {"domain": "gone.example", "raw": {"domain": "gone.example", "domain_exists": False}}
    assert calibrate.usable_evaluation(rec) == (None, "no_mail")
