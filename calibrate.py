#!/usr/bin/env python3
"""
calibrate.py -- check the scoring against real domains.

Why: our weights are judgment calls and the model is trained on synthetic data. Scanning real, well-known
domains shows what well-run organizations actually do, so we can see where the rubric is too harsh or too
lenient (e.g. how many big domains really use DNSSEC?) and give scores a real reference ("better than 62%
of well-known mail-enabled domains").

Steps:
    python calibrate.py scan                       # scans seed_domains.txt -> scans.jsonl (resumable)
    python calibrate.py scan --domains top-1m.csv --limit 500     # Tranco list (rank,domain) instead
    python calibrate.py analyze                    # -> calibration_report.md, domain_states.csv, reference_scores.json

Notes
  * Only public DNS queries are made, by default no connections to mail servers (add --mx-tls to include
    the port-25 TLS checks; many networks block them, and they send traffic to other people's servers).
  * Only domains that actually have MX records are analysed; CDN/tracking/ad domains with no mail would
    otherwise look like "no SPF, no DMARC" and distort the picture.
  * Real data tells us what is COMMON, not what is SECURE. Use it to sanity-check weights, not to replace judgment.
"""

import argparse
import csv
import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import checks
import scoring

HERE = Path(__file__).resolve().parent
MIN_COVERAGE = 40   # skip scans where less than this % of scored weight could be evidenced


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def load_domains(path, limit=None):
    """Read 'domain' or 'rank,domain' lines (Tranco format). Returns [(domain, rank_or_None)]."""
    out, seen = [], set()
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        rank = int(parts[0]) if len(parts) > 1 and parts[0].isdigit() else None
        try:
            d = checks.validate_domain(parts[-1])
        except ValueError:
            continue
        if d not in seen:
            seen.add(d)
            out.append((d, rank))
        if limit and len(out) >= limit:
            break
    return out


def load_records(path):
    """domain -> record. A successful record always wins over an earlier error."""
    recs = {}
    p = Path(path)
    if not p.exists():
        return recs
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r["domain"] not in recs or "raw" in r:
            recs[r["domain"]] = r
    return recs


def usable_evaluation(rec):
    """Return (evaluation, None) or (None, reason_for_exclusion)."""
    if "raw" not in rec:
        return None, "error"
    raw = rec["raw"]
    mx = raw.get("mx") or {}
    # Require EXPLICIT MX records. A bare A record makes a domain an "implicit MX" per RFC 5321, but
    # most web-only domains would then look like mail domains with no SPF/DMARC and distort the picture.
    if mx.get("present") is not True or mx.get("implicit_mx") or raw.get("domain_exists") is False:
        return None, "no_mail"
    ev = scoring.evaluate(scoring.raw_to_states(raw))
    if ev["score"] is None or ev["confidence"] < MIN_COVERAGE:
        return None, "low_confidence"
    return ev, None


def load_states(path):
    """Normalized check states of every usable scanned domain (feeds generate_training_data --from-scans)."""
    out = []
    for rec in load_records(path).values():
        ev, _ = usable_evaluation(rec)
        if ev:
            out.append(ev["states"])
    return out


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------

def scan(domains, out_path, workers=6, assess=None, mx_tls=False, log=print):
    """Scan domains concurrently, appending one JSON line each. Safe to stop and re-run (resumes)."""
    assess = assess or (lambda d: checks.assess_domain(d, mx_tls=mx_tls))
    done = {d for d, r in load_records(out_path).items() if "raw" in r}
    todo = [(d, r) for d, r in domains if d not in done]
    log(f"{len(domains)} domains requested, {len(done & {d for d, _ in domains})} already scanned, {len(todo)} to do")

    def work(item):
        d, rank = item
        try:
            return {"domain": d, "rank": rank, "raw": assess(d)}
        except Exception as e:
            return {"domain": d, "rank": rank, "error": f"{type(e).__name__}: {e}"}

    with open(out_path, "a", encoding="utf-8") as f, ThreadPoolExecutor(max_workers=workers) as ex:
        futures = [ex.submit(work, item) for item in todo]
        for n, fut in enumerate(as_completed(futures), 1):
            f.write(json.dumps(fut.result(), default=str) + "\n")
            f.flush()                                   # progress survives Ctrl+C
            if n % 10 == 0 or n == len(todo):
                log(f"  {n}/{len(todo)} scanned")
    return len(todo)


# ---------------------------------------------------------------------------
# Analyze
# ---------------------------------------------------------------------------

def analyze(in_path, out_dir=HERE, log=print):
    recs = load_records(in_path)
    rows, excluded = [], {"error": 0, "no_mail": 0, "low_confidence": 0}
    for d, rec in recs.items():
        ev, why = usable_evaluation(rec)
        if why:
            excluded[why] += 1
        else:
            rows.append((d, rec.get("rank"), ev))
    if not rows:
        raise SystemExit("No usable mail-enabled domains in the scan file. Check your network/DNS and re-run the scan.")

    rows.sort(key=lambda r: r[2]["score"])
    scores = sorted(ev["score"] for _, _, ev in rows)
    pct = lambda p: scores[min(len(scores) - 1, int(p / 100 * len(scores)))]
    tiers = {t: sum(1 for _, _, ev in rows if ev["tier"] == t) for t in ("low", "medium", "high")}
    n = len(rows)

    md = ["# Calibration report", "",
          f"Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')} from `{Path(in_path).name}`.", "",
          f"- Domains scanned: {len(recs)}",
          f"- Analysed (have MX records, enough checks completed): **{n}**",
          f"- Excluded: {excluded['no_mail']} with no explicit MX records, {excluded['low_confidence']} with too little evidence "
          f"(network/DNS problems), {excluded['error']} errors", "",
          "## Score distribution", "",
          f"Median **{pct(50)}**, 10th percentile {pct(10)}, 25th {pct(25)}, 75th {pct(75)}, 90th {pct(90)}.",
          f"Risk tiers: {tiers['low']} low ({round(100 * tiers['low'] / n)}%), "
          f"{tiers['medium']} medium ({round(100 * tiers['medium'] / n)}%), "
          f"{tiers['high']} high ({round(100 * tiers['high'] / n)}%).",
          "Scores are computed over the checks that returned evidence (domain-only scans usually lack DKIM, so every "
          "score here is provisional).", "",
          "## What do well-known mail domains actually do?", "",
          "| Check | Weight | Checked | " + " / ".join("states (worst to best)" for _ in [0]) + " | Note |",
          "|---|---|---|---|---|"]

    flags = []
    for key, (label, weight, options) in scoring.SPEC.items():
        names = [o[0] for o in options]
        counts = {nm: 0 for nm in names}
        for _, _, ev in rows:
            st = ev["states"][key]
            if st is not None:
                counts[st] += 1
        known = sum(counts.values())
        if weight == 0 and known:
            dist = " / ".join(f"{nm} {round(100 * counts[nm] / known)}%" for nm in names)
            md.append(f"| {label} | 0 | {known} | {dist} | diagnostic only (not scored) |")
            continue
        if known == 0:
            why = ("no selector was discovered by guessing: measurement-limited, can't judge the weight"
                   if key == "dkim" else "")
            md.append(f"| {label} | {weight} | 0 | not checked in this scan | {why} |")
            continue
        dist = " / ".join(f"{nm} {round(100 * counts[nm] / known)}%" for nm in names)
        best_share = counts[names[-1]] / known
        failing_share = sum(counts[o[0]] for o in options if o[1] < 0.5) / known
        note = ""
        if key == "dkim":
            note = "measurement-limited: selectors are guessed, so this can't be used to judge the weight"
        elif known < 20:
            note = "too few samples to judge"
        elif failing_share > 0.5 and weight >= 10:
            note = "MAJORITY FAIL this: penalty may be too harsh for real-world domains"
            flags.append(f"**{label}**: {round(100 * failing_share)}% of analysed domains lose most points here, but it carries weight {weight}. "
                         f"Consider lowering the weight or checking the check itself for false negatives.")
        elif best_share < 0.15:
            note = f"rarely reached even by big domains ({round(100 * best_share)}% best state)"
            if weight > 5:
                flags.append(f"**{label}**: only {round(100 * best_share)}% reach the best state, yet weight is {weight}. Consider lowering it.")
        elif best_share > 0.7 and weight <= 5:
            note = "near-universal: a miss is a real outlier"
            flags.append(f"**{label}**: {round(100 * best_share)}% reach the best state but weight is only {weight}. A miss may deserve more weight.")
        md.append(f"| {label} | {weight} | {known} | {dist} | {note} |")

    md += ["", "## Suggested weight review", "",
           "Only scored checks are reviewed. Compare each weight with how common the check is among the domains above."]
    md += [f"- {f}" for f in flags] or ["- No weights stand out against this sample."]
    md += ["", "## Lowest-scoring analysed domains (check these by hand: are the scores fair?)", ""]
    md += [f"- {d}: {ev['score']} ({ev['tier']}, {ev['confidence']}% confidence)" for d, _, ev in rows[:10]]
    md += ["", "## Highest-scoring analysed domains", ""]
    md += [f"- {d}: {ev['score']} ({ev['tier']}, {ev['confidence']}% confidence)" for d, _, ev in rows[::-1][:10]]
    md += ["", "## Caveats", "",
           "- Popular does not mean well-run. Treat this as a sanity check on the weights, not as ground truth.",
           "- DKIM is guessed from common selector names, so most domains show 'not_found' here. That is expected.",
           "- If this scan skipped MX TLS checks (the default), scores are computed over the other checks only."]

    out = Path(out_dir)
    (out / "calibration_report.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    with open(out / "domain_states.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "rank", "score", "tier", "confidence"] + scoring.CHECK_KEYS)
        for d, rank, ev in rows:
            w.writerow([d, rank, ev["score"], ev["tier"], ev["confidence"]] + [ev["states"][k] or "" for k in scoring.CHECK_KEYS])
    (out / "reference_scores.json").write_text(json.dumps(
        {"scores": scores, "n": n, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
         "source": Path(in_path).name}), encoding="utf-8")
    log(f"Analysed {n} domains. Median score {pct(50)}. Wrote calibration_report.md, domain_states.csv, reference_scores.json")
    for f in flags:
        log("  review: " + f.replace("**", ""))
    return {"n": n, "excluded": excluded, "flags": flags, "median": pct(50)}


def main():
    p = argparse.ArgumentParser(description="Calibrate the posture scoring against real domains")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--domains", default=str(HERE / "seed_domains.txt"))
    s.add_argument("--limit", type=int)
    s.add_argument("--out", default=str(HERE / "scans.jsonl"))
    s.add_argument("--workers", type=int, default=6)
    s.add_argument("--mx-tls", action="store_true", help="also run the port-25 TLS checks (slow; often blocked)")
    a = sub.add_parser("analyze")
    a.add_argument("--in", dest="inp", default=str(HERE / "scans.jsonl"))
    args = p.parse_args()
    if args.cmd == "scan":
        scan(load_domains(args.domains, args.limit), args.out, args.workers, mx_tls=args.mx_tls)
    else:
        analyze(args.inp)


if __name__ == "__main__":
    main()
