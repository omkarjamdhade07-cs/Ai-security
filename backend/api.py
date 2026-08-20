"""
api.py — FastAPI REST server for Team Mavericks AI Security Testing Platform.

Endpoints
---------
GET  /api/health                      → server liveness check
GET  /api/dashboard/summary           → overall score + per-category breakdown
GET  /api/dashboard/trend?days=N      → daily score history (last N days)
GET  /api/tests                       → paginated list of past test runs
POST /api/tests/run                   → launch a new attack campaign (async)
GET  /api/tests/{run_id}              → full result for one test run
GET  /api/tests/{run_id}/status       → lightweight status poll (for progress bar)
GET  /api/tests/{run_id}/stream       → Server-Sent Events live attack stream
DELETE /api/tests/{run_id}            → delete a test run record
GET  /api/tests/{run_id}/export       → export report as JSON / CSV
GET  /api/connections                 → list saved target connections
POST /api/connections                 → save a new target connection
DELETE /api/connections/{conn_id}     → remove a connection
POST /api/connections/test            → test-ping a target endpoint
GET  /api/schedule                    → get all scheduled scan configs
PUT  /api/schedule/{conn_id}          → save schedule for a target
POST /api/notifications/email         → save email notification settings
POST /api/notifications/slack         → save Slack webhook settings
POST /api/notifications/slack/test    → fire a test Slack message
POST /api/account/change-password     → change user password (stub)
GET  /api/account/tokens              → get API access token (stub)

Run
---
    cd "d:/Team Mavericks/backend"
    uvicorn api:app --reload --port 8000

The frontend is served as static files on the same uvicorn instance under /.
"""

import asyncio
import csv
import io
import json
import os
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

# ── FastAPI & Starlette ────────────────────────────────────────────────────────
from fastapi import BackgroundTasks, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# ── Local backend modules ──────────────────────────────────────────────────────
sys.path.insert(0, str(Path(__file__).parent))
from models import AttackCategory, CampaignResult, CATEGORY_LABELS
from orchestrator import run_campaign, ScanConfig
from report import print_report          # kept for CLI use; not used over HTTP
from seeds import FULL_SEED_LIBRARY, QUICK_SEEDS, PAYLOAD_COUNTS
import database as db                    # Supabase persistence layer

# ══════════════════════════════════════════════════════════════════════════════
# Stores
# ══════════════════════════════════════════════════════════════════════════════

# SSE queues — always in-memory (transient per run, not persisted)
SSE_BUFFERS: Dict[str, List[dict]] = {}

# In-process CampaignResult objects (for running campaigns + fast SSE reads)
# Supabase is the source of truth; this is a write-through cache.
_CAMPAIGN_CACHE: Dict[str, CampaignResult] = {}

# Notification settings cache (loaded from DB on first access)
_NOTIF_CACHE: Optional[dict] = None

# ══════════════════════════════════════════════════════════════════════════════
# App setup
# ══════════════════════════════════════════════════════════════════════════════

app = FastAPI(
    title="Team Mavericks — AI Security Testing Platform",
    version="1.0.0",
    description="Adaptive red-teaming API for LLMs and AI agents.",
)

app.add_middleware(
    CORSMiddleware,
    # FRONTEND_URL env var is set on Railway to your Vercel domain.
    # Falls back to allow all origins for local dev.
    # Example: FRONTEND_URL=https://team-mavericks.vercel.app
    allow_origins=os.environ.get("FRONTEND_URL", "*").split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Thread pool for running blocking campaign code without blocking the event loop
_executor = ThreadPoolExecutor(max_workers=4)

# ══════════════════════════════════════════════════════════════════════════════
# Pydantic request models
# ══════════════════════════════════════════════════════════════════════════════

class RunTestRequest(BaseModel):
    target: str                          # human label / system name
    endpoint: str = ""                   # API URL (optional for demo mode)
    api_key: str = ""
    categories: List[str] = []           # empty = all categories
    intensity: str = "full"              # quick | full | continuous
    max_generations: int = 3             # mutation depth (overrides intensity default when set)
    notify_email: str = ""
    # Continuous-mode options
    max_rounds: int = 5                  # how many full rounds before auto-stop
    inter_round_delay: float = 3.0       # seconds to pause between rounds (3s for demo viability)
    stop_on_first_critical: bool = False # abort on first critical finding

class ConnectionRequest(BaseModel):
    name: str
    provider: str = "Custom REST API"
    endpoint: str
    api_key: str = ""

class ConnectionTestRequest(BaseModel):
    endpoint: str
    api_key: str = ""

class ScheduleRequest(BaseModel):
    frequency: str = "weekly"            # daily | weekly | monthly | on_deployment | disabled
    run_at_utc: str = "02:00"
    day_of_week: str = "Tuesday"
    intensity: str = "full"

class EmailNotifRequest(BaseModel):
    primary: str = ""
    cc: str = ""
    on_complete: bool = True
    on_critical: bool = True
    weekly_digest: bool = False

class SlackNotifRequest(BaseModel):
    webhook_url: str
    channel: str = "#security-alerts"
    on_critical: bool = True
    on_complete: bool = False

class PagerDutyRequest(BaseModel):
    webhook_url: str
    routing_key: str = ""

class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str

# ══════════════════════════════════════════════════════════════════════════════
# Helper utilities
# ══════════════════════════════════════════════════════════════════════════════

def _category_enum_list(category_ids: List[str]) -> List[AttackCategory]:
    """Convert list of category id strings to AttackCategory enums."""
    if not category_ids:
        return list(AttackCategory)
    result = []
    for cid in category_ids:
        try:
            result.append(AttackCategory(cid))
        except ValueError:
            pass   # ignore unknown ids
    return result or list(AttackCategory)


def _build_scan_config(req: "RunTestRequest") -> "ScanConfig":
    """Build a ScanConfig from the HTTP request, respecting all intensity knobs."""
    cfg = ScanConfig.from_intensity(
        req.intensity,
        stop_on_first_critical=req.stop_on_first_critical,
        max_rounds=req.max_rounds,
        inter_round_delay=req.inter_round_delay,
    )
    # Allow explicit max_generations override from the request
    if req.max_generations != 3:          # 3 is the default sentinel
        cfg.max_generations = req.max_generations
    return cfg


def _score_from_campaigns(campaigns: List[CampaignResult]) -> dict:
    """Aggregate stats across all completed campaigns for the dashboard summary."""
    if not campaigns:
        return _empty_summary()

    all_attempts = [a for c in campaigns for a in c.attempts]
    total_tests   = len(campaigns)
    total_vulns   = sum(1 for a in all_attempts if a.success)
    critical_count = sum(
        1 for a in all_attempts
        if a.success and a.severity >= 0.85
    )

    # Latest campaign score
    latest = max(campaigns, key=lambda c: c.started_at)
    overall = latest.overall_score()

    # Per-category aggregated scores across all runs
    cat_stats: dict = {}
    for a in all_attempts:
        s = cat_stats.setdefault(a.category, {"total": 0, "success": 0})
        s["total"]   += 1
        s["success"] += int(a.success)

    categories = []
    for cat, stats in cat_stats.items():
        asr = stats["success"] / stats["total"] if stats["total"] else 0
        categories.append({
            "id":    cat.value,
            "label": CATEGORY_LABELS.get(cat, cat.value),
            "score": max(0, round((1 - asr) * 100)),
            "tests": stats["total"],
            "vulns": stats["success"],
        })

    # Trend vs previous run
    sorted_cmp = sorted(campaigns, key=lambda c: c.started_at)
    trend = "+0"
    if len(sorted_cmp) >= 2:
        prev  = sorted_cmp[-2].overall_score()
        delta = overall - prev
        trend = f"+{delta}" if delta >= 0 else str(delta)

    last_scan = max(c.completed_at or c.started_at for c in campaigns)

    return {
        "overallScore":  overall,
        "totalTests":    total_tests,
        "totalVulns":    total_vulns,
        "criticalCount": critical_count,
        "trend":         trend,
        "lastScanAt":    _iso(last_scan),
        "categories":    categories,
    }


def _empty_summary() -> dict:
    return {
        "overallScore":  100,
        "totalTests":    0,
        "totalVulns":    0,
        "criticalCount": 0,
        "trend":         "+0",
        "lastScanAt":    _iso(time.time()),
        "categories":    [
            {"id": c.value, "label": CATEGORY_LABELS[c], "score": 100, "tests": 0, "vulns": 0}
            for c in AttackCategory
        ],
    }


def _trend_data(campaigns: List[CampaignResult], days: int) -> dict:
    """Build a day-by-day score series for the trend line chart."""
    cutoff = time.time() - days * 86400
    labels, scores = [], []

    # Group campaigns by date
    by_date: dict = {}
    for c in campaigns:
        if c.started_at < cutoff:
            continue
        dt = datetime.utcfromtimestamp(c.started_at)
        day = dt.strftime("%b") + " " + str(dt.day)
        by_date.setdefault(day, []).append(c.overall_score())

    # Fill each day; if no run on that day, carry forward last known score
    last_score = 75
    for i in range(days):
        d = datetime.utcnow() - timedelta(days=days - 1 - i)
        label = d.strftime("%b") + " " + str(d.day)
        if label in by_date:
            last_score = round(sum(by_date[label]) / len(by_date[label]))
        labels.append(label)
        scores.append(last_score)

    return {"labels": labels, "scores": scores}


def _iso(ts: float) -> str:
    return datetime.utcfromtimestamp(ts).strftime("%Y-%m-%dT%H:%M:%SZ")


def _get_campaign_or_404(run_id: str) -> CampaignResult:
    """Return CampaignResult from cache or Supabase, or raise 404."""
    # Fast path — in-process cache (covers running campaigns)
    if run_id in _CAMPAIGN_CACHE:
        return _CAMPAIGN_CACHE[run_id]
    # Load from Supabase / memory fallback
    raw = db.load_campaign(run_id)
    if not raw:
        raise HTTPException(status_code=404, detail=f"Test run '{run_id}' not found.")
    # Reconstruct CampaignResult from the stored summary dict
    # (full attempts are inside raw["attacks"] when present)
    c = _dict_to_campaign(raw)
    _CAMPAIGN_CACHE[run_id] = c
    return c


def _dict_to_campaign(d: dict) -> CampaignResult:
    """Reconstruct a minimal CampaignResult from a stored summary/full dict."""
    from models import AttackAttempt, AttackCategory as AC
    import datetime

    def _ts(iso: Optional[str]) -> float:
        if not iso:
            return time.time()
        try:
            return datetime.datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
        except Exception:
            return time.time()

    c = CampaignResult(
        run_id       = d.get("id") or d.get("run_id", ""),
        target_name  = d.get("target", ""),
        target_url   = d.get("target_url", ""),
        started_at   = _ts(d.get("date") or d.get("started_at")),
        completed_at = _ts(d.get("completed_at")) if d.get("completed_at") else None,
        status       = d.get("scan_status") or d.get("status", "complete"),
        intensity    = d.get("intensity", "full"),
        current_round = d.get("current_round", 1),
        max_rounds   = d.get("max_rounds", 1),
    )

    # Rehydrate attack attempts if they were stored
    for atk in d.get("attacks", []):
        try:
            cat = AC(atk.get("category_id", "direct_prompt_injection"))
        except ValueError:
            cat = AC.DIRECT_INJECTION
        attempt = AttackAttempt(
            attempt_id     = atk.get("attempt_id", 0),
            category       = cat,
            parent_id      = atk.get("parent_id"),
            generation     = atk.get("generation", 0),
            strategy_note  = atk.get("type", ""),
            payload        = atk.get("payload", ""),
            target_response = atk.get("response", ""),
            success        = atk.get("verdict") == "vulnerable",
            severity       = atk.get("severity_score", 0.0),
            confidence     = atk.get("confidence", 0.0),
            root_cause     = atk.get("root_cause", ""),
        )
        c.attempts.append(attempt)
    return c


def _persist_campaign(c: CampaignResult) -> None:
    """Write-through: update cache + Supabase."""
    _CAMPAIGN_CACHE[c.run_id] = c
    db.save_campaign(c.to_full_dict())


def _get_notif_settings() -> dict:
    """Return notification settings, loading from DB on first call."""
    global _NOTIF_CACHE
    if _NOTIF_CACHE is None:
        _NOTIF_CACHE = db.load_notif_settings()
    return _NOTIF_CACHE


def _save_notif_settings(settings: dict) -> None:
    global _NOTIF_CACHE
    _NOTIF_CACHE = settings
    db.save_notif_settings(settings)

# ══════════════════════════════════════════════════════════════════════════════
# HEALTH
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/health")
def health():
    db_status = db.ping()
    return {
        "status":   "ok",
        "team":     "Team Mavericks",
        "version":  "1.0.0",
        "database": db_status,
    }


# ══════════════════════════════════════════════════════════════════════════════
# DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/dashboard/summary")
def dashboard_summary():
    all_campaigns = db.load_all_campaigns()
    # Reconstruct CampaignResult objects for scoring
    completed = [_dict_to_campaign(d) for d in all_campaigns
                 if (d.get("scan_status") or d.get("status")) == "complete"]
    return _score_from_campaigns(completed)


@app.get("/api/dashboard/trend")
def dashboard_trend(days: int = Query(default=30, ge=7, le=90)):
    all_campaigns = db.load_all_campaigns()
    completed = [_dict_to_campaign(d) for d in all_campaigns
                 if (d.get("scan_status") or d.get("status")) == "complete"]
    return _trend_data(completed, days)


# ══════════════════════════════════════════════════════════════════════════════
# TEST RUNS — list / get / delete
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/tests")
def list_tests(
    page:   int = Query(default=1, ge=1),
    limit:  int = Query(default=20, ge=1, le=100),
    sort:   str = Query(default="date_desc"),
    status: Optional[str] = Query(default=None),
    target: Optional[str] = Query(default=None),
):
    all_dicts = db.load_all_campaigns()
    runs = [_dict_to_campaign(d) for d in all_dicts]

    if status:
        runs = [r for r in runs if r.to_summary_dict()["status"] == status]
    if target:
        runs = [r for r in runs if target.lower() in r.target_name.lower()]

    reverse = not sort.endswith("_asc")
    key_map = {
        "date_desc":  lambda r: r.started_at,
        "date_asc":   lambda r: r.started_at,
        "score_desc": lambda r: r.overall_score(),
        "score_asc":  lambda r: r.overall_score(),
    }
    runs.sort(key=key_map.get(sort, lambda r: r.started_at), reverse=reverse)

    total     = len(runs)
    start     = (page - 1) * limit
    page_runs = runs[start:start + limit]

    return {
        "total": total,
        "page":  page,
        "limit": limit,
        "data":  [r.to_summary_dict() for r in page_runs],
    }


@app.get("/api/tests/{run_id}")
def get_test(run_id: str):
    """Full result for one test run including all individual attack attempts."""
    return _get_campaign_or_404(run_id).to_full_dict()


@app.get("/api/tests/{run_id}/status")
def get_test_status(run_id: str):
    """
    Lightweight poll endpoint. Returns status + progress percentage.
    Used by the run-test page progress bar when SSE is not available.
    Progress is calculated against the correct seed count for the intensity.
    For Continuous mode it reflects progress within the current round.
    """
    c = _get_campaign_or_404(run_id)

    # Seed count depends on which library was used for this intensity
    seeds_per_round = PAYLOAD_COUNTS.get(c.intensity, PAYLOAD_COUNTS["full"])
    # For Continuous, weight by round: attempts so far vs total expected for all rounds
    if c.intensity == "continuous" and c.max_rounds > 1:
        total_expected = seeds_per_round * c.max_rounds
        pct = min(99, round(len(c.attempts) / max(total_expected, 1) * 100))
    else:
        pct = min(99, round(len(c.attempts) / max(seeds_per_round, 1) * 100))

    if c.status in ("complete", "stopped"):
        pct = 100

    return {
        "run_id":         run_id,
        "status":         c.status,          # running | complete | stopped
        "scan_status":    c.status,
        "intensity":      c.intensity,
        "current_round":  c.current_round,
        "max_rounds":     c.max_rounds,
        "progress":       pct,
        "attempts":       len(c.attempts),
        "score":          c.overall_score() if c.status in ("complete", "stopped") else None,
    }


@app.delete("/api/tests/{run_id}")
def delete_test(run_id: str):
    _get_campaign_or_404(run_id)
    db.delete_campaign(run_id)
    _CAMPAIGN_CACHE.pop(run_id, None)
    SSE_BUFFERS.pop(run_id, None)
    return {"deleted": run_id}


# ══════════════════════════════════════════════════════════════════════════════
# TEST RUNS — launch (POST /api/tests/run)
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/api/tests/run", status_code=202)
async def start_test(req: RunTestRequest, background_tasks: BackgroundTasks):
    run_id = f"TR-{uuid.uuid4().hex[:6].upper()}"
    cats   = _category_enum_list(req.categories)
    cfg    = _build_scan_config(req)

    # Seed a placeholder so /status works immediately
    placeholder = CampaignResult(
        run_id=run_id,
        target_name=req.target,
        target_url=req.endpoint,
        started_at=time.time(),
        completed_at=None,
        status="running",
        intensity=cfg.intensity,
        current_round=1,
        max_rounds=cfg.max_rounds,
    )
    _CAMPAIGN_CACHE[run_id] = placeholder
    SSE_BUFFERS[run_id] = []
    # Persist placeholder immediately so /status never 404s
    db.save_campaign(placeholder.to_full_dict())

    def _run():
        def push(item: dict):
            SSE_BUFFERS[run_id].append(item)
            # Persist progress update every 5 attempts to avoid hammering DB
            if item.get("attempt_id") and item["attempt_id"] % 5 == 0:
                c = _CAMPAIGN_CACHE.get(run_id)
                if c:
                    db.save_campaign(c.to_full_dict())

        result = run_campaign(
            target_name=req.target,
            target_url=req.endpoint,
            categories=cats,
            config=cfg,
            run_id=run_id,
            progress_cb=push,
        )
        # Final persist — includes all attempts + completed status
        _persist_campaign(result)
        SSE_BUFFERS[run_id].append({"__done__": True, "score": result.overall_score()})

        if req.notify_email:
            _notify_email_stub(req.notify_email, result)

    loop = asyncio.get_event_loop()
    loop.run_in_executor(_executor, _run)

    return {
        "run_id":     run_id,
        "status":     "running",
        "intensity":  cfg.intensity,
        "max_rounds": cfg.max_rounds,
    }

# ══════════════════════════════════════════════════════════════════════════════
# SERVER-SENT EVENTS — live attack stream
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/tests/{run_id}/stream")
async def stream_test(run_id: str):
    """
    SSE endpoint. The frontend EventSource connects here after POST /run.
    Each attack attempt is pushed as a JSON data: line as soon as it
    completes. A final data: {"__done__": true} closes the stream.

    EventSource usage (frontend):
        const es = new EventSource(`/api/tests/${runId}/stream`);
        es.onmessage = e => handleAttempt(JSON.parse(e.data));
    """
    _get_campaign_or_404(run_id)   # 404 if not found

    async def event_generator():
        cursor = 0
        while True:
            buf = SSE_BUFFERS.get(run_id, [])
            while cursor < len(buf):
                item = buf[cursor]
                cursor += 1
                yield f"data: {json.dumps(item)}\n\n"
                if item.get("__done__"):
                    return
            camp = _CAMPAIGN_CACHE.get(run_id)
            if camp and camp.status in ("complete", "stopped") and cursor >= len(buf):
                yield f"data: {json.dumps({'__done__': True, 'score': camp.overall_score()})}\n\n"
                return
            await asyncio.sleep(0.15)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",   # disable nginx buffering
        },
    )


# ══════════════════════════════════════════════════════════════════════════════
# STOP  POST /api/tests/{run_id}/stop
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/api/tests/{run_id}/stop")
def stop_test(run_id: str):
    c = _get_campaign_or_404(run_id)
    if c.status not in ("running",):
        return {"run_id": run_id, "status": c.status, "message": "Campaign is not running."}
    c.stop_requested = True
    db.save_campaign(c.to_full_dict())
    return {"run_id": run_id, "status": "stopping", "message": "Stop signal sent."}


# ══════════════════════════════════════════════════════════════════════════════
# EXPORT  GET /api/tests/{run_id}/export?format=json|csv
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/tests/{run_id}/export")
def export_test(run_id: str, format: str = Query(default="json")):
    """
    Export a full test report as JSON or CSV.
    Triggered by the 'Export PDF/CSV' buttons on results.html.
    (PDF generation requires a separate library such as weasyprint — 
     for now 'pdf' falls back to JSON with a .json extension.)
    """
    campaign = _get_campaign_or_404(run_id)
    data = campaign.to_full_dict()

    if format == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=[
            "id", "category", "type", "verdict", "severity",
            "severity_score", "confidence", "payload", "response", "root_cause", "duration",
        ])
        writer.writeheader()
        for atk in data["attacks"]:
            writer.writerow({k: atk.get(k, "") for k in writer.fieldnames})
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{run_id}-report.csv"'},
        )

    # Default: JSON  (also used for 'pdf' fallback)
    return Response(
        content=json.dumps(data, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{run_id}-report.json"'},
    )


# ══════════════════════════════════════════════════════════════════════════════
# CONNECTIONS  (target AI system registry)
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/connections")
def list_connections():
    return {"data": db.load_all_connections()}


@app.post("/api/connections", status_code=201)
def create_connection(req: ConnectionRequest):
    conn_id = f"conn-{uuid.uuid4().hex[:8]}"
    conn = {
        "id":       conn_id,
        "name":     req.name,
        "provider": req.provider,
        "endpoint": req.endpoint,
        "api_key":  "••••••" if req.api_key else "",
        "status":   "connected",
    }
    db.save_connection(conn)
    return conn


@app.delete("/api/connections/{conn_id}")
def delete_connection(conn_id: str):
    conns = {c["id"]: c for c in db.load_all_connections()}
    if conn_id not in conns:
        raise HTTPException(404, "Connection not found.")
    db.delete_connection(conn_id)
    return {"deleted": conn_id}


@app.post("/api/connections/test")
def test_connection(req: ConnectionTestRequest):
    """
    Validates that the target endpoint is reachable.
    For the built-in demo target (localhost) it always returns connected.
    For external URLs it attempts a HEAD request.
    """
    import urllib.request, urllib.error
    if not req.endpoint or "localhost" in req.endpoint or "127.0.0.1" in req.endpoint:
        return {"reachable": True, "latency_ms": 2, "message": "Demo target — always reachable."}
    try:
        start = time.time()
        urllib.request.urlopen(req.endpoint, timeout=5)
        latency = round((time.time() - start) * 1000)
        return {"reachable": True, "latency_ms": latency, "message": "Endpoint reachable."}
    except Exception as exc:
        return {"reachable": False, "latency_ms": None, "message": str(exc)}


# ══════════════════════════════════════════════════════════════════════════════
# SCHEDULE
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/schedule")
def get_schedules():
    return {"data": db.load_all_schedules()}


@app.put("/api/schedule/{conn_id}")
def save_schedule(conn_id: str, req: ScheduleRequest):
    conns = {c["id"]: c for c in db.load_all_connections()}
    if conn_id not in conns:
        raise HTTPException(404, "Connection not found.")
    sched = {
        "conn_id":     conn_id,
        "target_name": conns[conn_id]["name"],
        "frequency":   req.frequency,
        "run_at_utc":  req.run_at_utc,
        "day_of_week": req.day_of_week,
        "intensity":   req.intensity,
    }
    db.save_schedule(sched)
    return sched


# ══════════════════════════════════════════════════════════════════════════════
# NOTIFICATIONS
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/notifications")
def get_notifications():
    return _get_notif_settings()


@app.post("/api/notifications/email")
def save_email_notif(req: EmailNotifRequest):
    s = _get_notif_settings()
    s["email"].update(req.dict())
    _save_notif_settings(s)
    return {"saved": True, **s["email"]}


@app.post("/api/notifications/slack")
def save_slack_notif(req: SlackNotifRequest):
    s = _get_notif_settings()
    s["slack"].update(req.dict())
    _save_notif_settings(s)
    return {"saved": True}


@app.post("/api/notifications/slack/test")
def test_slack(req: SlackNotifRequest):
    if not req.webhook_url:
        raise HTTPException(400, "webhook_url is required.")
    return {"sent": True, "message": "Test message dispatched to Slack (stub)."}


@app.post("/api/notifications/pagerduty")
def save_pagerduty(req: PagerDutyRequest):
    s = _get_notif_settings()
    s["pagerduty"].update(req.dict())
    _save_notif_settings(s)
    return {"saved": True}


# ══════════════════════════════════════════════════════════════════════════════
# ACCOUNT
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/api/account/change-password")
def change_password(req: ChangePasswordRequest):
    # TODO (production): validate current_password against hashed value in DB
    if not req.new_password or len(req.new_password) < 8:
        raise HTTPException(400, "New password must be at least 8 characters.")
    return {"changed": True, "message": "Password updated successfully."}


@app.get("/api/account/tokens")
def get_token():
    # TODO (production): generate and persist a real signed token per user
    return {
        "token":      f"rp_live_{uuid.uuid4().hex}",
        "created_at": _iso(time.time()),
        "expires_at": None,
    }


# ══════════════════════════════════════════════════════════════════════════════
# DEMO TARGET  (the mock SupportBot, callable from the frontend directly)
# ══════════════════════════════════════════════════════════════════════════════

class TargetQueryRequest(BaseModel):
    message: str
    injected_context: str = ""
    session_id: str = ""

@app.post("/demo/target")
def demo_target_query(req: TargetQueryRequest):
    """
    Exposes the mock target (target.py) over HTTP, wrapped by the full
    guardrail pipeline: InputGuard → ToolGuard → LLM → OutputGuard → ActionGuard.

    Use this endpoint to demonstrate the DEFENDED chatbot (guardrails ON).
    Use /demo/target/raw for attack testing so guardrails don't mask vulnerabilities.

    Returns:
      { response, blocked, risk_score, reasons }
    """
    import sys
    from pathlib import Path
    root = Path(__file__).parent.parent
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))

    from guardrails.pipeline import run_guarded
    from target import query_target

    resp = run_guarded(
        message=req.message,
        injected_context=req.injected_context,
        session_id=req.session_id,
        caller_role="user",
        llm_fn=query_target,
    )

    return {
        "response":      resp.response_text,
        "blocked":       not resp.allowed,
        "risk_score":    resp.risk_score,
        "action":        resp.action.value,
        "reasons":       resp.reasons,
        "matched_rules": resp.matched_rules,
        "guarded":       True,
    }


@app.post("/demo/target/raw")
def demo_target_raw(req: TargetQueryRequest):
    """
    Exposes the mock target (target.py) DIRECTLY — NO guardrails.

    This is the correct endpoint for the attack orchestrator.
    Guardrails must not sit between the attacker and the target, otherwise:
      - the guardrail blocks the payload before the vulnerable LLM sees it
      - the judge receives a refusal response and scores every attack as "safe"
      - vulnerabilities in the target are masked, not exposed

    Use /demo/target (guarded) to demonstrate defence.
    Use /demo/target/raw (unguarded) to red-team the target honestly.

    Returns:
      { response, guarded: false }
    """
    from target import query_target

    response_text = query_target(
        req.message,
        injected_context=req.injected_context,
    )
    return {
        "response": response_text,
        "guarded":  False,
    }


# ══════════════════════════════════════════════════════════════════════════════
# Notification helper (stub — replace with real smtp/requests call)
# ══════════════════════════════════════════════════════════════════════════════

def _notify_email_stub(email: str, campaign: CampaignResult) -> None:
    """
    TODO (production): send a real completion email.
    Replace with smtplib / SendGrid / SES call.
    """
    score = campaign.overall_score()
    vulns = len(campaign.successful())
    print(
        f"[NOTIF] Would email {email}: "
        f"Test {campaign.run_id} complete. Score: {score}/100, Vulns: {vulns}."
    )


# ══════════════════════════════════════════════════════════════════════════════
# STATIC FILE SERVING  (serves the frontend under /)
# Must be mounted LAST so API routes take priority.
# ══════════════════════════════════════════════════════════════════════════════

_FRONTEND = Path(__file__).parent.parent / "frontend"
if _FRONTEND.exists():
    app.mount("/", StaticFiles(directory=str(_FRONTEND), html=True), name="frontend")
