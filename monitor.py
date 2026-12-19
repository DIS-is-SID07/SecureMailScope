#!/usr/bin/env python3
"""
monitor.py -- automated continuous assessment.

Keeps a watchlist of domains, re-scans them on a schedule, stores every
result in a local SQLite file, and alerts when a check gets WORSE (DMARC
loosened, cert about to expire, MTA-STS vanished, score dropped, ...).

Design notes
  * History stores the RULE-based score (scoring.py), so numbers stay
    comparable over time even if you retrain the model.
  * Regressions are re-checked once before alerting, so a one-off DNS blip
    doesn't page you. (Unknown/timeouts never count as a change anyway.)
  * A scan where nothing could be checked (e.g. the monitoring host lost
    its network) is NOT stored, so outages don't pollute the history.
  * Alerts: always printed; also sent to a webhook and/or email if configured:
        ALERT_WEBHOOK_URL=https://hooks.slack.com/...      (Slack-style {"text": ...})
        SMTP_HOST, SMTP_PORT(587), SMTP_USER, SMTP_PASS, ALERT_FROM, ALERT_TO

Usage:
    python monitor.py add example.com example.org
    python monitor.py list
    python monitor.py scan                 # one pass (use this from cron / GitHub Actions)
    python monitor.py run --every 60       # keep running, scan every 60 minutes
    python monitor.py history example.com
"""

import argparse
import json
import os
import smtplib
import sqlite3
import sys
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

import checks
import scoring
import ai_layer

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

DB_PATH = Path(os.environ.get("POSTURE_DB", Path(__file__).resolve().parent / "posture_history.db"))
SCORE_DROP_ALERT = 10   # alert if the score falls by this many points or more


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------

def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path=None):
    conn = sqlite3.connect(path or DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS domains(domain TEXT PRIMARY KEY, added_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, scanned_at TEXT NOT NULL,
            score INTEGER, tier TEXT, confidence INTEGER, states TEXT NOT NULL, raw TEXT NOT NULL, scorer TEXT NOT NULL DEFAULT 'rules');
        CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(domain, id);
        CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, created_at TEXT NOT NULL,
            severity TEXT NOT NULL, message TEXT NOT NULL, scan_id INTEGER);
        CREATE TABLE IF NOT EXISTS monitor_settings(
            id INTEGER PRIMARY KEY CHECK (id = 1),
            enabled INTEGER NOT NULL DEFAULT 0,
            interval_minutes INTEGER NOT NULL DEFAULT 60,
            last_run TEXT
        );
        INSERT OR IGNORE INTO monitor_settings(id, enabled, interval_minutes, last_run)
        VALUES (1, 0, 60, NULL);
    """)
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
    if "scorer" not in columns:
        conn.execute("ALTER TABLE scans ADD COLUMN scorer TEXT NOT NULL DEFAULT 'rules'")
        conn.commit()
    return conn


def add_domain(conn, domain):
    d = checks.validate_domain(domain)          # raises ValueError if invalid
    conn.execute("INSERT OR IGNORE INTO domains(domain, added_at) VALUES (?, ?)", (d, _now()))
    conn.commit()
    return d


def remove_domain(conn, domain):
    conn.execute("DELETE FROM domains WHERE domain = ?", (checks.validate_domain(domain),))
    conn.commit()


def list_domains(conn):
    return [r["domain"] for r in conn.execute("SELECT domain FROM domains ORDER BY domain")]


def latest_scan(conn, domain):
    return conn.execute("SELECT * FROM scans WHERE domain = ? ORDER BY id DESC LIMIT 1", (domain,)).fetchone()


def history(conn, domain, limit=50):
    rows = conn.execute("SELECT * FROM scans WHERE domain = ? ORDER BY id DESC LIMIT ?", (domain, limit)).fetchall()
    return list(reversed(rows))


def recent_alerts(conn, domain=None, limit=20):
    if domain:
        q, args = "SELECT * FROM alerts WHERE domain = ? ORDER BY id DESC LIMIT ?", (domain, limit)
    else:
        q, args = "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
    return conn.execute(q, args).fetchall()




def get_scheduler_settings(conn):
    row = conn.execute(
        "SELECT enabled, interval_minutes, last_run FROM monitor_settings WHERE id = 1"
    ).fetchone()
    return {
        "enabled": bool(row["enabled"]),
        "interval_minutes": int(row["interval_minutes"]),
        "last_run": row["last_run"],
    }


def update_scheduler_settings(conn, enabled=None, interval_minutes=None):
    current = get_scheduler_settings(conn)
    enabled_value = current["enabled"] if enabled is None else bool(enabled)
    interval_value = current["interval_minutes"] if interval_minutes is None else int(interval_minutes)
    if interval_value not in {15, 30, 60, 180, 360, 720, 1440}:
        raise ValueError("Interval must be one of 15, 30, 60, 180, 360, 720 or 1440 minutes.")
    conn.execute(
        "UPDATE monitor_settings SET enabled = ?, interval_minutes = ? WHERE id = 1",
        (1 if enabled_value else 0, interval_value),
    )
    conn.commit()
    return get_scheduler_settings(conn)


def set_scheduler_last_run(conn, value=None):
    conn.execute("UPDATE monitor_settings SET last_run = ? WHERE id = 1", (value or _now(),))
    conn.commit()


# ---------------------------------------------------------------------------
# Change detection
# ---------------------------------------------------------------------------

def detect_changes(prev_states, new_states, prev_score, new_score):
    """List of (severity, message). Only compares checks known in BOTH scans."""
    alerts = []
    for key, (label, weight, _) in scoring.SPEC.items():
        a, b = prev_states.get(key), new_states.get(key)
        if a is None or b is None or a == b:
            continue
        names = scoring.state_names(key)
        if names.index(b) < names.index(a):
            alerts.append(("high" if weight >= 10 else "medium", f"{label} regressed: {a} -> {b}"))
        else:
            alerts.append(("info", f"{label} improved: {a} -> {b}"))
    if prev_score is not None and new_score is not None and prev_score - new_score >= SCORE_DROP_ALERT:
        alerts.append(("high", f"Score dropped from {prev_score} to {new_score}"))
    return alerts


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def _run(domain, assess):
    raw = assess(domain)
    evidence = scoring.evaluate(scoring.raw_to_states(raw))
    report = ai_layer.build_report(raw, scorer="model", llm=None)
    evidence["score"] = report["score"]
    evidence["tier"] = report["tier"]
    return raw, evidence


def scan_domain(conn, domain, assess=None, confirm_delay=20, sleep=time.sleep):
    """
    Scan one domain, store the result, record alerts.
    confirm_delay: seconds to wait before re-checking a regression (None = don't re-check).
    """
    assess = assess or checks.assess_domain
    prev = latest_scan(conn, domain)
    raw, ev = _run(domain, assess)
    if ev["score"] is None:
        why = ("the domain does not exist in DNS (NXDOMAIN)" if raw.get("domain_exists") is False
               else "no checks could be completed (network problem?)")
        return {"domain": domain, "skipped": why, "alerts": []}

    alerts = []
    if prev:
        prev_states = json.loads(prev["states"])
        prior_score = prev["score"] if (prev["scorer"] or "rules") == "model" else None
        alerts = detect_changes(prev_states, ev["states"], prior_score, ev["score"])
        if confirm_delay is not None and any(sev != "info" for sev, _ in alerts):
            sleep(confirm_delay)                       # filter one-off blips
            raw, ev = _run(domain, assess)
            if ev["score"] is None:
                return {"domain": domain, "skipped": "re-check failed to complete", "alerts": []}
            prior_score = prev["score"] if (prev["scorer"] or "rules") == "model" else None
            alerts = detect_changes(prev_states, ev["states"], prior_score, ev["score"])

    cur = conn.execute(
        "INSERT INTO scans(domain, scanned_at, score, tier, confidence, states, raw, scorer) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (domain, _now(), ev["score"], ev["tier"], ev["confidence"],
         json.dumps(ev["states"]), json.dumps(raw, default=str), "model"))
    for sev, msg in alerts:
        conn.execute("INSERT INTO alerts(domain, created_at, severity, message, scan_id) VALUES (?,?,?,?,?)",
                     (domain, _now(), sev, msg, cur.lastrowid))
    conn.commit()
    return {"domain": domain, "scan_id": cur.lastrowid, "score": ev["score"], "tier": ev["tier"],
            "confidence": ev["confidence"], "scorer": "model", "alerts": alerts, "first_scan": prev is None,
            "previous_score": prev["score"] if prev else None}


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------

def format_alerts(domain, alerts):
    return f"[posture] {domain}\n" + "\n".join(f"  {sev.upper():<6} {msg}" for sev, msg in alerts)


def notify(domain, alerts, log=print):
    """Print everything; push only non-info alerts to webhook/email."""
    if not alerts:
        return
    log(format_alerts(domain, alerts))
    actionable = [a for a in alerts if a[0] != "info"]
    if not actionable:
        return
    text = format_alerts(domain, actionable)

    url = os.environ.get("ALERT_WEBHOOK_URL")
    if url and requests:
        try:
            requests.post(url, json={"text": text}, timeout=10).raise_for_status()
        except Exception as e:
            log(f"  (webhook failed: {e})")

    host, to = os.environ.get("SMTP_HOST"), os.environ.get("ALERT_TO")
    if host and to:
        try:
            msg = EmailMessage()
            msg["Subject"] = f"Posture alert: {domain}"
            msg["From"] = os.environ.get("ALERT_FROM", os.environ.get("SMTP_USER", "posture@localhost"))
            msg["To"] = to
            msg.set_content(text)
            with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=15) as s:
                s.starttls()
                if os.environ.get("SMTP_USER"):
                    s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
                s.send_message(msg)
        except Exception as e:
            log(f"  (email failed: {e})")


def scan_all(conn, assess=None, confirm_delay=20, log=print):
    results = []
    for d in list_domains(conn):
        try:
            r = scan_domain(conn, d, assess, confirm_delay)
        except Exception as e:                      # one bad domain must not stop the rest
            log(f"{d}: scan failed ({type(e).__name__}: {e})")
            continue
        if r.get("skipped"):
            log(f"{d}: skipped - {r['skipped']}")
        else:
            tag = "baseline" if r["first_scan"] else f"was {r['previous_score']}"
            log(f"{d}: {r['score']}/100 ({r['tier']}, {r['confidence']}% confidence, {tag})")
            notify(d, r["alerts"], log)
        results.append(r)
    return results


def run_loop(conn, every_minutes, confirm_delay=20):
    print(f"Monitoring {len(list_domains(conn))} domain(s) every {every_minutes} min. Ctrl+C to stop.")
    try:
        while True:
            started = time.time()
            print(f"--- scan at {_now()} ---")
            scan_all(conn, confirm_delay=confirm_delay)
            time.sleep(max(1, every_minutes * 60 - (time.time() - started)))
    except KeyboardInterrupt:
        print("\nStopped.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(description="Continuous email-posture monitoring")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add");    a.add_argument("domains", nargs="+")
    r = sub.add_parser("remove"); r.add_argument("domains", nargs="+")
    sub.add_parser("list")
    s = sub.add_parser("scan");   s.add_argument("--no-confirm", action="store_true")
    u = sub.add_parser("run");    u.add_argument("--every", type=int, default=60, help="minutes between scans")
    u.add_argument("--no-confirm", action="store_true")
    h = sub.add_parser("history"); h.add_argument("domain"); h.add_argument("--limit", type=int, default=15)
    args = p.parse_args()

    conn = connect()
    try:
        if args.cmd == "add":
            for d in args.domains:
                print("watching", add_domain(conn, d))
        elif args.cmd == "remove":
            for d in args.domains:
                remove_domain(conn, d)
        elif args.cmd == "list":
            for d in list_domains(conn):
                row = latest_scan(conn, d)
                print(f"{d:<30} " + (f"{row['score']}/100 at {row['scanned_at']}" if row else "not scanned yet"))
        elif args.cmd == "scan":
            scan_all(conn, confirm_delay=None if args.no_confirm else 20)
        elif args.cmd == "run":
            run_loop(conn, args.every, None if args.no_confirm else 20)
        elif args.cmd == "history":
            for row in history(conn, checks.validate_domain(args.domain), args.limit):
                print(f"{row['scanned_at']}  {row['score']:>3}/100  {row['tier']:<6}  conf {row['confidence']}%")
            for al in recent_alerts(conn, checks.validate_domain(args.domain), 10):
                print(f"  alert {al['created_at']} [{al['severity']}] {al['message']}")
    except ValueError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
