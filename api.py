"""
SecureMailScope API: thin FastAPI adapter around the existing Python engine.
Run with: uvicorn api:app --reload --host 127.0.0.1 --port 8000
"""
import json
import asyncio
from contextlib import suppress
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
import traceback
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
    allow_methods=["*"],
    allow_headers=["*"],
)

_scheduler_task = None
_scheduler_wakeup = asyncio.Event()


def _monitor_settings():
    conn = monitor.connect()
    try:
        return monitor.get_scheduler_settings(conn)
    finally:
        conn.close()


async def _monitor_scheduler():
    """Persistent, configurable scheduler owned by this FastAPI process."""
    while True:
        _scheduler_wakeup.clear()
        settings = await asyncio.to_thread(_monitor_settings)
        if not settings["enabled"]:
            await _scheduler_wakeup.wait()
            continue
        interval = settings["interval_minutes"] * 60
        try:
            await asyncio.wait_for(_scheduler_wakeup.wait(), timeout=interval)
            continue  # settings changed; reload them before scheduling
        except asyncio.TimeoutError:
            pass
        try:
            await asyncio.to_thread(_run_monitor_pass)
        except Exception as exc:
            print(f"Scheduled monitoring pass failed: {type(exc).__name__}: {exc}")


def _run_monitor_pass(domain=None):
    conn = monitor.connect()
    try:
        if domain:
            result = monitor.scan_domain(conn, checks.validate_domain(domain))
            results = [result]
            if not result.get("skipped"):
                monitor.notify(result["domain"], result["alerts"])
        else:
            results = monitor.scan_all(conn)
        monitor.set_scheduler_last_run(conn)
        return results
    finally:
        conn.close()


@app.on_event("startup")
async def start_monitor_scheduler():
    global _scheduler_task
    if _scheduler_task is None or _scheduler_task.done():
        _scheduler_task = asyncio.create_task(_monitor_scheduler())


@app.on_event("shutdown")
async def stop_monitor_scheduler():
    global _scheduler_task
    if _scheduler_task:
        _scheduler_task.cancel()
        with suppress(asyncio.CancelledError):
            await _scheduler_task
        _scheduler_task = None

class ScanRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    selectors: list[str] = Field(default_factory=list, max_length=40)
    include_mx_tls: bool = True
    scorer: str = "model"
    llm: Optional[str] = "ollama"


class MonitorSettingsRequest(BaseModel):
    enabled: Optional[bool] = None
    interval_minutes: Optional[int] = Field(default=None, ge=15, le=1440)


class MonitorScanRequest(BaseModel):
    domain: Optional[str] = Field(default=None, min_length=1, max_length=253)

class WatchRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SecureMailScope API"}

@app.post("/api/scan")
def scan_domain(payload: ScanRequest):
    if payload.scorer not in {"rules", "model"}:
        raise HTTPException(status_code=400, detail="scorer must be 'rules' or 'model'")
    if payload.llm not in {None, "ollama"}:
        raise HTTPException(status_code=400, detail="llm must be 'ollama' or null")
    try:
        domain = checks.validate_domain(payload.domain)
        selectors = list(dict.fromkeys(s.strip() for s in payload.selectors if s.strip()))
        raw = checks.assess_domain(domain, selectors or None, mx_tls=payload.include_mx_tls)
        report = ai_layer.build_report(raw, scorer="model", llm=payload.llm)
        return {"report": report, "raw": raw}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        print(f"\nScan failed for {payload.domain!r}")
        traceback.print_exc()
        raise HTTPException(
            status_code=500,
            detail="The scan could not be completed. Check the API terminal for details."
        )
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

@app.get("/api/monitor/settings")
def get_monitor_settings():
    conn = monitor.connect()
    try:
        return monitor.get_scheduler_settings(conn)
    finally:
        conn.close()


@app.put("/api/monitor/settings")
def put_monitor_settings(payload: MonitorSettingsRequest):
    conn = monitor.connect()
    try:
        result = monitor.update_scheduler_settings(
            conn, enabled=payload.enabled, interval_minutes=payload.interval_minutes
        )
        _scheduler_wakeup.set()
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        conn.close()


@app.post("/api/monitor/scan")
async def run_monitor_scan(payload: Optional[MonitorScanRequest] = None):
    try:
        domain = payload.domain if payload else None
        results = await asyncio.to_thread(_run_monitor_pass, domain)
        return {"results": results}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        print(f"Manual monitoring scan failed: {type(exc).__name__}: {exc}")
        raise HTTPException(status_code=500, detail="Monitoring scan failed. Check the API terminal.")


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
