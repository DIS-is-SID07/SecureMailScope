#!/usr/bin/env python3
"""
Email Crypto Posture Checker v2 -- Streamlit dashboard.

Run from this folder:
    streamlit run dashboard.py
"""

import json
import os

import pandas as pd
import streamlit as st

import ai_layer
import checks
import email_analyzer
import monitor

st.set_page_config(page_title="Email Crypto Posture Checker v2", page_icon="🔒", layout="centered")

ICONS = {"high": "🔴", "medium": "🟠", "low": "🟡"}


@st.cache_data(ttl=600, show_spinner=False)
def cached_assess(domain, selectors):
    return checks.assess_domain(domain, list(selectors))


def selected_selectors(selectors_text, headers_text):
    from_headers = checks.selectors_from_headers(headers_text)
    typed = [s.strip() for s in selectors_text.split(",") if s.strip()]
    return tuple(dict.fromkeys(from_headers + typed))


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.subheader("Settings")
    scorer_label = st.radio(
        "Scoring method",
        ["Experimental ML comparison", "Rule-based (official)"],
        help="The rule-based score is always the official result. The trained model is shown separately "
             "for comparison because it was trained on synthetic labels derived from the same rules.")
    scorer = "model" if scorer_label == "Experimental ML comparison" else "rules"
    if scorer == "model" and not ai_layer.model_available():
        st.warning("No model files found. Run generate_training_data.py and train_classifier.py "
                   "(rule-based scoring will be used meanwhile).")

    summary_options = ["Template (no LLM)", "Ollama (local)"]
    if os.environ.get("ANTHROPIC_API_KEY"):
        summary_options.append("Claude API (paid)")
    summary_label = st.selectbox("Who writes the summary?", summary_options)
    llm = {"Ollama (local)": "ollama", "Claude API (paid)": "claude"}.get(summary_label)
    st.caption("The LLM only writes the short summary. Findings and score never depend on it.")

    selectors_text = st.text_input("DKIM selectors to try (comma-separated)",
                                   value="google,selector1,selector2,default,k1,s1,s2,mail")

st.title("🔒 Email Cryptographic Posture Checker")
st.caption("SPF, DKIM, DMARC, MTA-STS, TLS-RPT, MX TLS version and certificate, DNSSEC and DANE.")

tab_single, tab_batch, tab_monitor, tab_email = st.tabs(["Single domain", "Batch", "Monitoring", "Email analysis"])

# ---------------------------------------------------------------------------
# Single domain
# ---------------------------------------------------------------------------
with tab_single:
    domain = st.text_input("Domain to assess", placeholder="e.g. example.com")
    headers_text = st.text_area(
        "Optional: paste a sent email's headers to find the real DKIM selector",
        height=100, placeholder="DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=selector1; ...")

    if st.button("Run Assessment", type="primary"):
        if not domain:
            st.error("Enter a domain first.")
        else:
            try:
                with st.spinner(f"Checking {domain} ..."):
                    raw = cached_assess(domain, selected_selectors(selectors_text, headers_text))
                with st.spinner("Building report ..."):
                    report = ai_layer.build_report(raw, scorer, llm)
            except ValueError as e:
                st.error(str(e))
                st.stop()

            for note in report["notes"]:
                st.warning(note)
            for note in report.get("info", []):
                st.info(note)

            if report["score"] is None:
                st.error(report["summary"] if report.get("domain_exists") is False
                         else "Not enough checks could be completed to score this domain.")
            else:
                c1, c2, c3 = st.columns(3)
                c1.metric("Posture score", f"{report['score']}/100")
                c2.metric("Provisional category" if report.get("assessment_status") == "incomplete" else "Posture category",
                          report["tier"].capitalize())
                c3.metric("Evidence coverage", f"{report['evidence_coverage']}%")
                st.progress(min(max(report["score"], 0), 100) / 100)
                status_note = "Category is provisional because one or more checks are unverified." if report.get("assessment_status") == "incomplete" else "All configured checks returned a result."
                st.caption(f"Official score: transparent rule engine · {status_note} · summary by: {report['summary_source']}")
                pc = report.get("percentile")
                if pc:
                    st.caption(f"Better than {pc['percent']}% of {pc['n']} well-known mail-enabled domains "
                               f"(calibration scan {pc['created'][:10]}).")
                if report.get("ml_score") is not None:
                    st.info(f"Experimental ML estimate: {report['ml_score']}/100 ({report['ml_tier']}). "
                            "This is a comparison only; the rule-based score remains the official result.")
                st.write(report["summary"])

            if report["unverified"]:
                st.info("Could not verify (left out of the score): " + ", ".join(report["unverified"])
                        + ". Unknown means insufficient evidence, not automatically a security failure.")
                if "DKIM" in report["unverified"]:
                    st.caption("DKIM: guessed selectors did not identify a key. Paste headers from a real sent message to discover its selector.")
                if "MX TLS version" in report["unverified"] or "MX certificate" in report["unverified"]:
                    st.caption("MX TLS: outbound SMTP connections use port 25, which some networks block or time out. Results may need checking from another network.")
                if "SPF" in report["unverified"] or "SPF lookup limit" in report["unverified"]:
                    st.caption("SPF: DNS errors, unresolved nested policies, or unsupported macro expansion can prevent a complete static analysis.")

            st.subheader("Findings & recommended fixes")
            if report["score"] is None:
                st.write("No findings: nothing could be scored.")
            elif not report["findings"]:
                st.write("No issues found in the checks that ran.")
            for f in report["findings"]:
                st.markdown(f"{ICONS[f['severity']]} **{f['issue']}** ({f['severity']})")
                st.markdown(f"→ {f['fix']}")

            if report.get("diagnostics"):
                st.subheader("Bonus diagnostics (not included in score)")
                st.caption("These are confirmed MX transport observations. They do not affect the official score or evidence coverage.")
                for item in report["diagnostics"]:
                    st.markdown(f"{ICONS[item['severity']]} **{item['issue']}** ({item['severity']})")
                    st.markdown(f"→ {item['fix']}")

            st.subheader("Per-check breakdown")
            table = pd.DataFrame([{
                "Check": c["label"], "Status": c["state"],
                "Points": "n/a" if c["earned"] is None else f"{c['earned']} / {c['weight']}"}
                for c in report["checks"]])
            st.dataframe(table, hide_index=True)

            with st.expander("Raw findings (JSON)"):
                st.json(raw)
            st.download_button("Download report (JSON)",
                               json.dumps({"report": report, "raw": raw}, indent=2, default=str),
                               file_name=f"{raw['domain']}_posture.json", mime="application/json")

# ---------------------------------------------------------------------------
# Batch
# ---------------------------------------------------------------------------
with tab_batch:
    st.write("One domain per line (max 25). Uses the scoring method chosen in the sidebar.")
    batch_text = st.text_area("Domains", height=150, placeholder="example.com\nexample.org")
    if st.button("Run batch"):
        domains = list(dict.fromkeys(d.strip() for d in batch_text.splitlines() if d.strip()))[:25]
        if not domains:
            st.error("Enter at least one domain.")
        else:
            rows, progress = [], st.progress(0.0)
            selectors = selected_selectors(selectors_text, "")
            for i, d in enumerate(domains, 1):
                try:
                    rep = ai_layer.build_report(cached_assess(d, selectors), scorer, None)
                    rows.append({"Domain": rep["domain"], "Score": rep["score"], "Tier": rep["tier"],
                                 "Experimental ML score": rep.get("ml_score"),
                                 "Evidence coverage %": rep["evidence_coverage"], "Findings": len(rep["findings"]),
                                 "Top issue": rep["findings"][0]["issue"] if rep["findings"] else ""})
                except ValueError as e:
                    rows.append({"Domain": d, "Score": None, "Tier": "error", "Evidence coverage %": 0,
                                 "Findings": 0, "Top issue": str(e)})
                progress.progress(i / len(domains))
            result = pd.DataFrame(rows).sort_values("Score", na_position="last")
            st.dataframe(result, hide_index=True)
            st.download_button("Download CSV", result.to_csv(index=False),
                               file_name="posture_batch.csv", mime="text/csv")

# ---------------------------------------------------------------------------
# Monitoring (history + alerts; scanning itself runs via monitor.py)
# ---------------------------------------------------------------------------
with tab_monitor:
    st.write("Watched domains are re-scanned on a schedule and you're alerted when a check gets worse. "
             "The scheduler runs separately: in a terminal, `python monitor.py run --every 60` "
             "(or call `python monitor.py scan` from cron).")
    mconn = monitor.connect()

    new_domain = st.text_input("Add a domain to monitor", placeholder="example.com", key="mon_add")
    if st.button("Add to watchlist"):
        try:
            st.success(f"Now watching {monitor.add_domain(mconn, new_domain)}")
        except ValueError as e:
            st.error(str(e))

    watched = monitor.list_domains(mconn)
    if not watched:
        st.info("No domains yet. Add one above.")
    else:
        summary = []
        for d in watched:
            row = monitor.latest_scan(mconn, d)
            summary.append({"Domain": d, "Score": row["score"] if row else None,
                            "Tier": row["tier"] if row else "not scanned yet",
                            "Last scan (UTC)": row["scanned_at"] if row else ""})
        st.dataframe(pd.DataFrame(summary), hide_index=True)

        pick = st.selectbox("Domain", watched)
        if st.button("Scan now"):
            with st.spinner(f"Scanning {pick} ..."):
                result = monitor.scan_domain(mconn, pick, confirm_delay=None)
            if result.get("skipped"):
                st.warning(result["skipped"])
            else:
                st.success(f"{pick}: {result['score']}/100 ({result['tier']})")
                for sev, msg in result["alerts"]:
                    st.markdown(f"{ICONS.get(sev, 'ℹ️')} {msg}")

        rows = monitor.history(mconn, pick, 100)
        if len(rows) >= 2:
            hist = pd.DataFrame({"Score": [r["score"] for r in rows]},
                                index=pd.to_datetime([r["scanned_at"] for r in rows]))
            st.line_chart(hist)
        elif rows:
            st.caption("Baseline recorded. The trend chart appears after the second scan.")

        alerts = monitor.recent_alerts(mconn, pick, 20)
        if alerts:
            st.subheader("Recent alerts")
            st.dataframe(pd.DataFrame([{"When (UTC)": a["created_at"], "Severity": a["severity"],
                                        "Alert": a["message"]} for a in alerts]), hide_index=True)

# ---------------------------------------------------------------------------
# Email analysis (checks an actual message, not just a domain's setup)
# ---------------------------------------------------------------------------
with tab_email:
    st.write("Upload a message (.eml) or paste it with full headers. It is analysed in this app and not stored. "
             "In Gmail: open the message, menu (three dots), **Show original**. In Outlook: File, Save As, .eml.")
    uploaded = st.file_uploader("Email file", type=["eml", "txt"])
    pasted = st.text_area("...or paste the raw message (headers and body)", height=160, key="email_paste")
    live = st.checkbox("Also look up the sender domain's DMARC policy (public DNS query)")

    if st.button("Analyze email"):
        raw_msg = uploaded.getvalue() if uploaded else pasted.encode("utf-8", errors="replace")
        if not raw_msg.strip():
            st.error("Upload or paste a message first.")
        else:
            rep = email_analyzer.analyze_email(raw_msg, lookup_sender=live)
            icon = {"high risk": "🔴", "suspicious": "🟠", "low risk": "🟢"}[rep["verdict"]]
            c1, c2, c3 = st.columns(3)
            c1.metric("Verdict", f"{icon} {rep['verdict'].capitalize()}")
            c2.metric("Risk score", f"{rep['risk_score']}/100")
            c3.metric("Auth-Results header", "Present" if rep["authentication_verified"] else "Missing")
            dkim_status = rep["dkim_verification"]["status"].upper().replace("NOT_SIGNED", "NOT SIGNED")
            st.metric("Independent DKIM verification", dkim_status)
            if rep["dkim_verification"]["signatures"]:
                st.dataframe(pd.DataFrame(rep["dkim_verification"]["signatures"]), hide_index=True)
            st.write(rep["summary"])
            for n in rep["notes"]:
                st.info(n)

            sender = rep["sender"]
            st.caption(f"From: {sender['display_name']} <{sender['address']}> · Subject: {rep['subject']}")

            st.subheader("Findings")
            real = [f for f in rep["findings"] if f["severity"] != "info"]
            if not real:
                st.write("No warning signs found in the checks that ran.")
            for f in real:
                st.markdown(f"{ICONS.get(f['severity'], '🟡')} **{f['issue']}** ({f['severity']})")
                st.markdown(f"→ {f['advice']}")

            st.subheader("Authentication")
            a = rep["auth"]
            yn = lambda v: "unknown" if v is None else ("yes" if v else "no")
            st.dataframe(pd.DataFrame([
                {"Check": "SPF", "Result": a["spf"] or "unknown", "Aligned with From": yn(a["aligned_spf"])},
                {"Check": "DKIM", "Result": a["dkim"] or "unknown", "Aligned with From": yn(a["aligned_dkim"])},
                {"Check": "DMARC", "Result": a["dmarc"] or "unknown", "Aligned with From": "n/a"}]),
                hide_index=True)

            if rep["hops"]:
                st.subheader("Delivery path (oldest first)")
                st.dataframe(pd.DataFrame(rep["hops"]), hide_index=True)
            if rep["links"]:
                st.subheader("Links")
                st.dataframe(pd.DataFrame(rep["links"]), hide_index=True)
            if rep["attachments"]:
                st.subheader("Attachments (SHA-256 can be looked up on VirusTotal)")
                st.dataframe(pd.DataFrame(rep["attachments"]), hide_index=True)
            st.caption("The Authentication-Results header is receiver-reported evidence. Independent DKIM "
                       "verification separately checks each signature against its selector's DNS public key. "
                       "Triage aid, not a replacement for a mail security gateway.")
