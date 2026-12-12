#!/usr/bin/env python3
"""
Generate synthetic training data for the posture model (v2).

Improvements over v1:
  * Labels come from scoring.py -- the same rules the dashboard uses.
  * Configurations are CORRELATED: each synthetic domain gets a hidden
    "maturity" level, so well-run domains tend to do everything well and
    sloppy ones do everything badly (independent coin flips produced
    unrealistic combinations).
  * Unknowns are included (port 25 blocked, DKIM selector guessed wrong,
    ...), so the model learns to cope with missing information.
  * Optional label noise (--noise) simulates expert disagreement, so the
    model isn't just memorizing a formula. Be upfront that the data is
    synthetic/rule-derived.

Usage:
    python generate_training_data.py --rows 20000 --noise 2.0
"""

import argparse
import csv
import random
from pathlib import Path

import scoring

HERE = Path(__file__).resolve().parent


def sample_states(rng):
    maturity = rng.betavariate(2, 2)
    states = {}
    for key, (_, _, options) in scoring.SPEC.items():
        idx = round(min(max(rng.gauss(maturity, 0.25), 0.0), 1.0) * (len(options) - 1))
        states[key] = options[idx][0]

    # Bonus MX probes are intentionally not model features or score inputs.
    # Keep a simulated network outcome only for diagnostics/report tests.
    if rng.random() < 0.25:        states["mx_tls"] = None
    if rng.random() < 0.10:        # DNS timeout on TLSA
        states["dane"] = None
    if rng.random() < 0.4:  # guessed selector list may miss the real selector
        states["dkim"] = None  # absence of a guessed key is unknown, not a failure
    return scoring.normalize_states(states)


def make_row(rng, noise, pool=None, real_fraction=0.0):
    """pool: real scanned state dicts (see calibrate.py). real_fraction of rows are resampled from it; the
    rest come from the synthetic model so weak configurations stay well covered."""
    if pool and rng.random() < real_fraction:
        states = scoring.normalize_states(dict(rng.choice(pool)))
    else:
        states = sample_states(rng)
    ev = scoring.evaluate(states)
    score = ev["score"]
    if noise > 0:
        score = int(min(100, max(0, round(score + rng.gauss(0, noise)))))
    row = {k: c for k, c in zip(scoring.MODEL_FEATURE_KEYS, scoring.model_states_to_vector(states))}
    row["score"] = score
    row["risk_tier"] = scoring.tier_for(score)
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=20000)
    parser.add_argument("--noise", type=float, default=2.0, help="std-dev of label noise in points (0 = none)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", default=str(HERE / "training_data.csv"))
    parser.add_argument("--from-scans", help="scans.jsonl from calibrate.py: mix real scanned configurations into the data")
    parser.add_argument("--real-fraction", type=float, default=0.5, help="share of rows drawn from real scans")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    pool = None
    if args.from_scans:
        import calibrate
        pool = calibrate.load_states(args.from_scans)
        print(f"Using {len(pool)} real scanned configurations for {args.real_fraction:.0%} of rows")
    rows = [make_row(rng, args.noise, pool, args.real_fraction) for _ in range(args.rows)]
    with open(args.out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to {args.out} (label noise: {args.noise} points)")


if __name__ == "__main__":
    main()
