"""
SecureMailScope API: thin FastAPI adapter around the existing Python engine.
Run with: uvicorn api:app --reload --host 127.0.0.1 --port 8000
"""
import json
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

import ai_layer
import checks
import email_analyzer
import monitor

app = FastAPI(
    title="SecureMailScope API",
    version="0.1.0",
    description="Local API for the SecureMailScope email-security assessment engine.",
)

# Local development only. Do not expose this development API directly to the internet.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    selectors: list[str] = Field(default_factory=list, max_length=40)
    include_mx_tls: bool = True
    scorer: str = "rules"

class WatchRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SecureMailScope API"}

@app.post("/api/scan")
def scan_domain(payload: ScanRequest):
    if payload.scorer not in {"rules", "model"}:
        raise HTTPException(status_code=400, detail="scorer must be 'rules' or 'model'")
    try:
        domain = checks.validate_domain(payload.domain)
        selectors = list(dict.fromkeys(s.strip() for s in payload.selectors if s.strip()))
        raw = checks.assess_domain(domain, selectors or None, mx_tls=payload.include_mx_tls)
        report = ai_layer.build_report(raw, scorer=payload.scorer, llm=None)
        return {"report": report, "raw": raw}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        # Keep internal exception details in the local server log, not the browser response.
        print(f"Scan failed for {payload.domain!r}: {type(exc).__name__}: {exc}")
        raise HTTPException(status_code=500, detail="The scan could not be completed. Check the API terminal for details.")

@app.post("/api/email/analyze")
async def analyze_email(file: UploadFile = File(...), lookup_sender: bool = False):
    name = (file.filename or "").lower()
    if not (name.endswith(".eml") or name.endswith(".txt")):
        raise HTTPException(status_code=400, detail="Upload an .eml or .txt email file.")
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Email file is larger than the 5 MB limit.")
    try:
        return email_analyzer.analyze_email(data, lookup_sender=lookup_sender)
    except Exception as exc:
        print(f"Email analysis failed: {type(exc).__name__}: {exc}")
        raise HTTPException(status_code=400, detail="Could not parse this email file.")

@app.get("/api/monitor/domains")
def monitor_domains():
    conn = monitor.connect()
    try:
        domains = monitor.list_domains(conn)
        result = []
        for domain in domains:
            row = monitor.latest_scan(conn, domain)
            result.append({
                "domain": domain,
                "score": row["score"] if row else None,
                "tier": row["tier"] if row else None,
                "scanned_at": row["scanned_at"] if row else None,
            })
        return {"domains": result}
    finally:
        conn.close()

@app.post("/api/monitor/domains")
def add_monitor_domain(payload: WatchRequest):
    conn = monitor.connect()
    try:
        domain = monitor.add_domain(conn, payload.domain)
        return {"domain": domain, "message": "Domain added to monitoring watchlist."}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        print(f"Watchlist update failed: {type(exc).__name__}: {exc}")
        raise HTTPException(status_code=500, detail="Could not update the watchlist.")
    finally:
        conn.close()

@app.delete("/api/monitor/domains/{domain}")
def remove_monitor_domain(domain: str):
    conn = monitor.connect()
    try:
        monitor.remove_domain(conn, domain)
        return {"domain": domain, "message": "Domain removed from watchlist."}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()

@app.get("/api/monitor/history/{domain}")
def monitor_history(domain: str):
    try:
        domain = checks.validate_domain(domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    conn = monitor.connect()
    try:
        rows = monitor.history(conn, domain, 100)
        alerts = monitor.recent_alerts(conn, domain, 20)
        return {
            "history": [
                {"scanned_at": row["scanned_at"], "score": row["score"], "tier": row["tier"],
                 "confidence": row["confidence"]}
                for row in rows
            ],
            "alerts": [
                {"created_at": row["created_at"], "severity": row["severity"], "message": row["message"]}
                for row in alerts
            ],
        }
    finally:
        conn.close()

# Serve the built React frontend from this same service in production.
# The API routes above remain available under /api.
FRONTEND_DIST = Path(__file__).resolve().parent / "frontend" / "dist"
if FRONTEND_DIST.is_dir():
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
