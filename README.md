# SecureMailScope

Educational email-security tooling: a **domain posture checker**, **continuous monitoring**, an **email message
analyzer**, and a **calibration scanner** that tests the scoring against real domains.
See `SETUP_GUIDE.md` to install and run it, and `TECHNICAL_AUDIT.md` for the standards review and known limits.

    pip install -r requirements.txt
    python generate_training_data.py && python train_classifier.py     # experimental ML only
    pytest -q
    streamlit run dashboard.py

## What it does
- **Domain posture** (`checks.py`, `scoring.py`, `ai_layer.py`): SPF (RFC 7208-oriented static analysis), DMARC (with
  parent-domain policy discovery), DKIM, MTA-STS, TLS-RPT, plus zero-weight diagnostics: DNSKEY/TLSA publication
  and MX TLS/certificate probes.
- **Monitoring** (`monitor.py`): re-scans a watchlist, stores history in SQLite, alerts (console, webhook, email)
  when a check gets worse. Regressions are re-checked before alerting; unknown never counts as a change.
- **Email analysis** (`email_analyzer.py`): receiver-reported SPF/DKIM/DMARC, **independent DKIM signature
  verification** (dkimpy), spoofing indicators, transport encryption, links, attachments (with SHA-256).
- **Calibration** (`calibrate.py`): scans real domains, reports what they actually do, suggests weight reviews, and
  builds the "better than X% of well-known domains" reference.

## Scoring (project-defined 100-point posture index)
| Check | Weight | | Check | Weight |
|---|---:|---|---|---:|
| SPF | 20 | | MTA-STS | 20 |
| SPF lookup reliability | 5 | | TLS-RPT | 5 |
| DKIM | 20 | | DMARC `p=` | 21 |
| DMARC subdomain (`sp=`/inherited) | 9 | | **Total** | **100** |

DMARC credit: `none` 25%, `quarantine` 75%, `reject` 100%. DKIM selectors are guessed in a domain-only scan, so DKIM is
usually *unknown*; unknown checks are excluded from the score and lower **evidence coverage**. A report with unknown
scored checks is **provisional**. DNSKEY, TLSA and MX TLS/certificate checks carry zero points and never affect the
score. Weights and thresholds are project rubric choices, not IETF values or breach probabilities. The Random Forest
is experimental (trained on labels derived from these same rules) and never replaces the rule score.

## DNS reliability
Lookups retry and fail over from the system resolver to public fallbacks. NXDOMAIN/NoAnswer are negative answers;
timeouts stay *unknown*. Configure before starting:
`SECUREMAILSCOPE_DNS_FALLBACKS="1.1.1.1,8.8.8.8"` (empty disables; **queried names are sent to these resolvers**),
`SECUREMAILSCOPE_DNS_TIMEOUT="2.0"`, `SECUREMAILSCOPE_DNS_RETRIES="2"`.

## Email analysis limits
`Authentication-Results` is receiver-reported and shown separately from the independent DKIM check. SPF and DMARC
are not re-evaluated per message. DKIM results: `pass`, `fail` (including body-hash mismatch), `unknown` (DNS/key
problems), `malformed`, `not_signed`, `unavailable` (dkimpy missing). Forwarded or re-saved copies can fail
verification. Heuristics (link-text mismatch, urgency wording) can flag legitimate marketing mail. Triage, not a
gateway. The message is analysed locally and never stored.

## Revision 5.2
Fixes from an independent review: DKIM tamper detection, DMARC subdomain inheritance, nonexistent-domain handling,
per-scan DNS diagnostics, SPF lower-bound. Details and tests: `TECHNICAL_AUDIT.md`, `test_fixes.py`.


## Premium React dashboard (new)

A React + Vite frontend and FastAPI adapter are included in this revision. They reuse the existing Python checks, scoring, email analysis and SQLite monitoring modules.

See `DASHBOARD_SETUP.md` for Windows setup and the two-terminal launch instructions. The dashboard is local-only by default; do not expose the development API to the public internet.
