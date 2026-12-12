#!/usr/bin/env python3
"""
ai_layer.py -- turns raw findings into a complete report.

Design (a change from v1):
  * SCORE  : your trained model (or the shared rule scorer).
  * FINDINGS: generated from the tables in scoring.py -- always present,
              always consistent with the score, even if no LLM is running.
  * SUMMARY: the ONLY thing an LLM writes (Ollama or Claude), from facts we
             pass in. If the LLM is down or misbehaves, a template summary
             is used instead and the report is still complete.

Usage:
    python ai_layer.py example.com [--model] [--ollama|--claude]
"""

import json
import os
import sys
from functools import lru_cache
from pathlib import Path

import scoring

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

HERE = Path(__file__).resolve().parent
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/generate")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")
CLAUDE_MODEL = os.environ.get("CLAUDE_MODEL", "claude-sonnet-4-6")

REF_PATH = HERE / "reference_scores.json"


def percentile(score):
    """How the official rule score ranks against the calibration scan (None if none has been analysed)."""
    if score is None or not REF_PATH.exists():
        return None
    try:
        ref = json.loads(REF_PATH.read_text())
        scores = ref["scores"]
    except (OSError, ValueError, KeyError):
        return None
    if not scores:
        return None
    below = sum(1 for x in scores if x < score)
    equal = sum(1 for x in scores if x == score)
    return {"percent": round(100 * (below + 0.5 * equal) / len(scores)), "n": len(scores),
            "created": str(ref.get("created", ""))}


SUMMARY_PROMPT = """You are an email-security auditor. Write 2 plain-language sentences
(at most 60 words) summarizing this assessment for a non-expert.
Use ONLY the facts below. Do not add findings, change severities, or invent numbers.
A protocol that is present but weak is "weak", never "missing". Unverified checks
are unknown, not failures. Return plain text only, no JSON, no bullet points.

Domain: {domain}
Score: {score}/100 (posture category: {tier}). Evidence coverage: {confidence}% of total check weight.
Findings (already decided):
{findings}
Could not be verified: {unverified}
"""


# ---------------------------------------------------------------------------
# Trained model
# ---------------------------------------------------------------------------

def model_available():
    return (HERE / "tier_model.joblib").exists() and (HERE / "score_model.joblib").exists()


@lru_cache(maxsize=1)
def _load_models():
    import joblib
    return joblib.load(HERE / "tier_model.joblib"), joblib.load(HERE / "score_model.joblib")


def model_predict(states):
    import pandas as pd
    tier_model, score_model = _load_models()
    X = pd.DataFrame([scoring.model_states_to_vector(states)], columns=scoring.MODEL_FEATURE_KEYS)
    score = int(round(min(100.0, max(0.0, float(score_model.predict(X)[0])))))
    return score, str(tier_model.predict(X)[0])


# ---------------------------------------------------------------------------
# Summaries
# ---------------------------------------------------------------------------

def template_summary(report):
    score, tier = report["score"], report["tier"]
    if score is None:
        return "Not enough checks could be completed to score this domain."
    top = report["findings"][0]["issue"] if report["findings"] else None
    opener = {"low": "Strong posture overall.",
              "medium": "Moderate posture with room to improve.",
              "high": "Weak posture with significant gaps."}.get(tier, "")
    if report.get("assessment_status") == "incomplete":
        opener = "Preliminary assessment (some checks could not be verified): " + opener[0].lower() + opener[1:]
    tail = f" Biggest issue: {top}." if top else " No issues were found in the checks that ran."
    if report["confidence"] < 100:
        tail += f" Evidence coverage: {report['confidence']}% of total check weight; the rest could not be verified."
    return opener + tail


def _prompt(report):
    findings = "\n".join(f"- [{f['severity']}] {f['issue']}" for f in report["findings"]) or "- none"
    return SUMMARY_PROMPT.format(
        domain=report["domain"], score=report["score"], tier=report["tier"],
        confidence=report["confidence"], findings=findings,
        unverified=", ".join(report["unverified"]) or "none")


def summarize_with_ollama(report):
    resp = requests.post(OLLAMA_URL, json={"model": OLLAMA_MODEL, "prompt": _prompt(report), "stream": False},
                         timeout=60)
    resp.raise_for_status()
    return resp.json().get("response", "").strip()


def summarize_with_claude(report):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise RuntimeError("ANTHROPIC_API_KEY is not set")
    resp = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
        json={"model": CLAUDE_MODEL, "max_tokens": 300,
              "messages": [{"role": "user", "content": _prompt(report)}]},
        timeout=30)
    resp.raise_for_status()
    return resp.json()["content"][0]["text"].strip()


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def build_report(raw, scorer="rules", llm=None):
    """
    scorer: "rules" (shared scoring.py) or "model" (trained random forest)
    llm:    None (template summary), "ollama", or "claude"
    Always returns a complete report; problems are listed in report["notes"].
    """
    ev = scoring.evaluate(scoring.raw_to_states(raw))
    report = {
        "domain": raw.get("domain", ""),
        "score": ev["score"],
        "tier": ev["tier"],
        "assessment_status": ev["assessment_status"],
        "rule_score": ev["score"],
        "rule_tier": ev["tier"],
        "ml_score": None,
        "ml_tier": None,
        # Backward-compatible key; this is weighted evidence coverage, not
        # statistical confidence that the score is correct.
        "confidence": ev["confidence"],
        "evidence_coverage": ev["confidence"],
        "checks": ev["checks"],
        "findings": ev["findings"],
        "diagnostics": ev["diagnostics"],
        "unverified": ev["unverified"],
        "scorer": "rules",
        "notes": [],
        "info": [],
        "domain_exists": raw.get("domain_exists"),
        "percentile": percentile(ev["score"]),
    }
    dmarc_raw = raw.get("dmarc") or {}
    if dmarc_raw.get("inherited"):
        report["info"].append(
            f"No DMARC record exists at {raw.get('domain')}, so the policy of the parent domain "
            f"{dmarc_raw.get('policy_domain')} applies (effective policy: {dmarc_raw.get('policy')}).")
    if raw.get("domain_exists") is False:
        report["notes"].append(f"{raw.get('domain')} does not exist in DNS (NXDOMAIN), so nothing could be scored. "
                               "Check the spelling; your DNS resolver could also be blocking the name.")

    if scorer == "model" and ev["score"] is not None:
        # The ML model is trained on synthetic labels derived from this same
        # rubric. It is therefore an experimental approximation, not an
        # independent security verdict. Keep the transparent rule score as
        # the official score and expose the model output separately.
        if not model_available():
            report["notes"].append("Trained model files not found. Run generate_training_data.py "
                                   "then train_classifier.py to enable the experimental comparison.")
        else:
            try:
                report["ml_score"], report["ml_tier"] = model_predict(ev["states"])
                report["scorer"] = "rules (official) + ML (experimental)"
            except Exception as e:
                report["notes"].append(f"Experimental ML prediction failed ({e}); rule score remains authoritative.")

    summary = None
    if llm and report["score"] is not None:
        try:
            summary = {"ollama": summarize_with_ollama, "claude": summarize_with_claude}[llm](report)
            report["summary_source"] = llm
        except Exception as e:
            reason = "could not reach Ollama (is `ollama serve` running?)" \
                if llm == "ollama" and "Connection" in type(e).__name__ else str(e)
            report["notes"].append(f"{llm} summary unavailable: {reason}. Showing the template summary instead.")
    if raw.get("domain_exists") is False:
        summary = f"{raw.get('domain')} does not exist in DNS, so there is no email configuration to assess."
        report["summary_source"] = "template"
    if not summary:
        summary = template_summary(report)
        report["summary_source"] = "template"
    report["summary"] = summary
    return report


if __name__ == "__main__":
    import checks
    if len(sys.argv) < 2:
        sys.exit("usage: python ai_layer.py example.com [--model] [--ollama|--claude]")
    raw = checks.assess_domain(sys.argv[1])
    llm = "ollama" if "--ollama" in sys.argv else "claude" if "--claude" in sys.argv else None
    print(json.dumps(build_report(raw, "model" if "--model" in sys.argv else "rules", llm), indent=2))
