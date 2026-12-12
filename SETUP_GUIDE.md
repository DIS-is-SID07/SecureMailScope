# Setup Guide: SecureMailScope

This guide takes you from a downloaded zip to a running app. It assumes you have never run the project before.
Your older projects are not touched: this lives in its own folder with its own packages.

## What you need first
- **Python 3.10 or newer.** Check with `python3 --version` (Mac/Linux) or `python --version` (Windows).
  If it's missing, install it from python.org. On Windows, tick "Add Python to PATH" during install.
- **An internet connection.** The DNS and mail-server checks query the real internet.
- About 500 MB of disk space for the packages.

## Part 1: Install (about 5 minutes)

**1. Unzip** the zip somewhere **next to** your old project, not inside it. You should end up with a folder
called `securemailscope`.

**2. Open a terminal inside that folder.**
- Mac: right-click the folder, "New Terminal at Folder". Or `cd` to it.
- Windows: open the folder in File Explorer, click the address bar, type `cmd`, press Enter.

**3. Create a virtual environment** (a private set of packages so projects don't clash):

| | Mac / Linux | Windows |
|---|---|---|
| Create | `python3 -m venv .venv` | `python -m venv .venv` |
| Activate | `source .venv/bin/activate` | `.venv\Scripts\activate` |

When active, your prompt starts with `(.venv)`. You must activate it again each time you open a new terminal.
*Windows PowerShell blocked it?* Run `Set-ExecutionPolicy -Scope Process Bypass` and try the activate line again.

**4. Install the packages:**

    pip install -r requirements.txt

**5. Generate training data and train the model.** The scoring model is not included in the zip, because you
train it on your machine so it matches your package versions:

    python generate_training_data.py
    python train_classifier.py

Expect about 95% tier accuracy and about 2 points of score error. It saves `tier_model.joblib` and
`score_model.joblib` in the folder. The model is experimental: the rule-based score is always the official one, and
the ML estimate is shown separately. (Old `.joblib` files from earlier versions will not work; retrain.)

**6. Run the tests:**

    pytest -q

You should see all tests pass (38 at the time of writing). If any fail, see Troubleshooting below.

## Part 2: Run the app

    streamlit run dashboard.py

Your browser opens at http://localhost:8501. Press Ctrl+C in the terminal to stop it. The sidebar holds the settings
and there are four tabs.

### Tab 1: Single domain
1. Type a domain (e.g. `example.com`) and click **Run Assessment**.
2. You get a **score**, a **risk category**, and an **evidence coverage %**. Coverage is lower when some checks couldn't run (a domain-only scan can't discover the DKIM
   selector, so most scans are marked **provisional** until you paste real headers).
3. Read the **findings** (each with a recommended fix) and the **per-check breakdown** to see where points went.
4. Optional: paste a sent email's headers into the box to find the real **DKIM selector**; this turns the DKIM check from unknown into a real result.
5. If the domain doesn't exist you get a clear message (not a score). If you scan a subdomain with no DMARC record of its own, the
   parent domain's policy is used and the report says so.

Sidebar options: **Scoring method** (Trained model, or Rule-based) and **Who writes the summary** (a built-in
template, Ollama, or Claude). The score and findings never depend on the LLM.

### Tab 2: Batch
Paste up to 25 domains, one per line, click **Run batch**, and download the results as CSV.

### Tab 3: Monitoring (continuous assessment)
Re-scans domains on a schedule and alerts you when something gets worse.
1. Add domains in the tab, or in a terminal: `python monitor.py add example.com example.org`
2. Start the scheduler in its **own terminal** (venv activated) and leave it running:

       python monitor.py run --every 60

   (every 60 minutes). The first scan of each domain is a baseline and creates no alerts.
3. Back in the tab you see the score trend and recent alerts. **Scan now** forces an immediate scan.

Other commands: `python monitor.py list`, `scan` (one pass; use this from cron), `history example.com`, `remove example.com`.

Get alerts outside the terminal by setting environment variables **before** starting the scheduler:
- Slack-style webhook: `ALERT_WEBHOOK_URL=https://hooks.slack.com/...`
- Email: `SMTP_HOST`, `SMTP_PORT` (587), `SMTP_USER`, `SMTP_PASS`, `ALERT_FROM`, `ALERT_TO`

Setting a variable: Mac/Linux `export ALERT_WEBHOOK_URL="..."`; Windows `set ALERT_WEBHOOK_URL=...` (cmd) or
`$env:ALERT_WEBHOOK_URL="..."` (PowerShell). The tool only monitors while the scheduler process runs, so a laptop that
sleeps misses scans. For real use, run it on an always-on machine.

### Tab 4: Email analysis
Checks an actual message for spoofing, bad links and dangerous attachments.
1. Get the message with full headers. Gmail: open it, three dots, **Show original** (or **Download message**).
   Outlook: File, Save As, `.eml`.
2. Upload the file or paste the raw text, then click **Analyze email**.
3. You get a verdict, a risk score, findings, the receiver-reported authentication results, an **independent DKIM signature check**
   (needs `dkimpy`, installed by requirements, and internet/DNS), the delivery path, links and attachments (with SHA-256).

**Try it right now with the samples** (no real email needed): upload `samples/phishing_example.eml` (expect **High risk**)
and `samples/legit_example.eml` (expect **Low risk**). Command-line version:

    python email_analyzer.py samples/phishing_example.eml

## Part 3: Optional extras

**Ollama (a free local LLM for the summary text)**
1. Install Ollama from ollama.com.
2. `ollama pull llama3.2`
3. Keep `ollama serve` running (it may already run in the background).
4. In the sidebar, set "Who writes the summary?" to **Ollama (local)**.
If Ollama isn't reachable, you get a warning and the template summary. Nothing breaks.

**Claude API (paid)**
Set `ANTHROPIC_API_KEY` before starting Streamlit, then choose **Claude API (paid)** in the sidebar. Only the summary
text is sent (domain, score and findings), never raw email content.

## Part 4: Calibrate against real domains (recommended before you present)

Our weights are judgment calls and the model learns from synthetic data. Scanning real, well-known domains shows
what organizations actually do, so you can check whether the scoring is fair (e.g. Google scoring too low) and give
scores a real reference ("better than X% of well-known domains"). Run these from the project folder with the
virtual environment active:

1. **Scan.** About 100 well-known domains from `seed_domains.txt` takes a few minutes:

       python calibrate.py scan

   It saves each result to `scans.jsonl` as it goes, so you can stop with Ctrl+C and re-run to resume.
   For a bigger, ranked sample, download the Tranco list (tranco-list.eu), then:

       python calibrate.py scan --domains top-1m.csv --limit 500

   Only public DNS lookups are made. By default it does **not** connect to mail servers (add `--mx-tls` to include the
   port-25 TLS checks; many networks block them, and they send traffic to other people's servers, so use it sparingly).
2. **Analyze:**

       python calibrate.py analyze

   This writes `calibration_report.md` (what real domains do, plus a "suggested weight review"), `domain_states.csv`,
   and `reference_scores.json`. Open the report and read it: check the lowest-scoring domains by hand and ask whether
   those scores are fair. If you see a check where most big domains fail but the weight is high, lower that weight in
   `scoring.py`.
3. **After you adjust weights, retrain using the real configurations too:**

       python generate_training_data.py --from-scans scans.jsonl
       python train_classifier.py

   Half the training rows now come from real scanned configurations, half from the synthetic model (so bad setups are
   still covered). The labels still come from our rules, so say this honestly: real data makes the *inputs* realistic.
4. Restart the dashboard. Scores now show "Better than X% of N well-known mail-enabled domains."

Good to know: only domains with explicit MX records are analyzed (ad/CDN domains without mail would distort the picture), DKIM
is excluded from weight suggestions because selectors are guessed, and popular does not mean well-run. Send me
`calibration_report.md` if you want help deciding which weights to change.

## Folder map
| File | What it does |
|---|---|
| `dashboard.py` | The web app (4 tabs) |
| `checks.py` | Collects the DNS/TLS findings for a domain |
| `scoring.py` | The one shared scoring rubric (weights live here) |
| `ai_layer.py` | Builds the report; trained-model scoring; optional LLM summary |
| `generate_training_data.py`, `train_classifier.py` | Build and train the model |
| `monitor.py` | Continuous monitoring, history, alerts |
| `calibrate.py`, `seed_domains.txt` | Scan real domains and check/calibrate the scoring |
| `email_analyzer.py` | Analyses an actual email message |
| `test_*.py` | Tests (`pytest -q`); `test_fixes.py` covers the review fixes |
| `TECHNICAL_AUDIT.md` | Standards review, fixes and known limitations |
| `samples/` | Two example emails |
| `posture_history.db` | Created automatically by monitoring |

## Troubleshooting

| Problem | Fix |
|---|---|
| `python: command not found` | Use `python3` (Mac/Linux) or reinstall Python with "Add to PATH" (Windows). |
| `streamlit: command not found` or `ModuleNotFoundError` | The virtual environment isn't active. Run the activate command again (you should see `(.venv)`), then `pip install -r requirements.txt`. |
| Warning: "Trained model files not found" | You skipped step 5. Run `python generate_training_data.py` then `python train_classifier.py`. Rule-based scoring is used meanwhile. |
| Model gives version warnings or errors | Models trained on another machine/version. Retrain with step 5. |
| "MX TLS version / certificate" shown as **unverified** | Your network blocks outbound port 25 (common on home, campus and cloud networks). This is not a failure of the domain. Try a phone hotspot or a server that allows port 25. |
| Every check says "missing" for a real domain | DNS is blocked or filtered on your network (some school/work networks). Try another network. |
| "does not exist in DNS" for a real domain | Check the spelling; some school/work resolvers block names. Try another network or set `SECUREMAILSCOPE_DNS_FALLBACKS="1.1.1.1,8.8.8.8"`. |
| Ollama warning | Run `ollama serve`, and make sure you ran `ollama pull llama3.2`. The report still works without it. |
| `Address already in use` / port 8501 busy | Another Streamlit is running. Close it, or use `streamlit run dashboard.py --server.port 8502`. |
| Monitoring shows no new scans | The scheduler terminal must stay open and running `python monitor.py run`. |
| A test fails | Copy the full error message and send it over. Tests that touch the network are mocked, so failures usually mean a package version problem. |

## Good to know
- Scores come from judgment-based weights in `scoring.py` (project-defined, not IETF values), not from real breach data. The model is trained on synthetic
  data, so it imitates the rules (say this in any presentation). Edit weights in `scoring.py`, then retrain (step 5).
- The email analyzer is a triage aid, not a mail security gateway. It trusts the receiving server's
  Authentication-Results header and can flag legitimate marketing mail.
- Data leaving your machine: public DNS queries (to your resolver, and to 1.1.1.1/8.8.8.8 as a fallback; set
  `SECUREMAILSCOPE_DNS_FALLBACKS=""` to disable that), and summary text if you choose Claude. Emails are analysed locally and never stored.
