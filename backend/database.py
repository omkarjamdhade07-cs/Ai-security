"""
database.py — Supabase persistence layer
Team Mavericks AI Security Testing Platform

Architecture
────────────
  • Supabase (PostgreSQL) is the primary store when SUPABASE_URL +
    SUPABASE_KEY env vars are present.
  • When those vars are missing (local dev without a Supabase project)
    the module falls back to pure in-memory dicts so the app still runs.
  • All public functions are synchronous and safe to call from FastAPI
    route handlers or background threads.

Tables (created via supabase/schema.sql)
────────────────────────────────────────
  campaigns       — one row per test run (full JSON blob)
  connections     — saved target AI system credentials
  schedules       — automated scan schedules per connection
  notif_settings  — notification preferences (single row, upserted)

Design decisions
────────────────
  • CampaignResult is stored as a single JSONB column (`data`).
    This avoids 87+ individual rows for each attack attempt and keeps
    reads fast (single SELECT instead of JOIN).
  • connections / schedules / notif_settings are small tables with
    individual columns for easy filtering in Supabase Studio.
  • All writes are wrapped in try/except so a Supabase outage never
    crashes a live red-team scan — data degrades to in-memory only.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional

# ── Load .env if present (local dev) ─────────────────────────────────────────
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), '..', '.env'))
except ImportError:
    pass  # python-dotenv optional — Railway injects vars directly

# ── Supabase client ───────────────────────────────────────────────────────────
SUPABASE_URL: Optional[str] = os.environ.get("SUPABASE_URL", "").strip()
SUPABASE_KEY: Optional[str] = os.environ.get("SUPABASE_KEY", "").strip()

_client = None          # supabase.Client instance or None
_db_available = False   # True once a successful ping is confirmed


def _get_client():
    """Lazy-initialise the Supabase client (once per process)."""
    global _client, _db_available
    if _client is not None:
        return _client
    if not SUPABASE_URL or not SUPABASE_KEY:
        return None
    try:
        from supabase import create_client
        _client = create_client(SUPABASE_URL, SUPABASE_KEY)
        # Quick ping — list campaigns table with limit 1
        _client.table("campaigns").select("run_id").limit(1).execute()
        _db_available = True
        print("[DB] Supabase connected ✓")
    except Exception as exc:
        print(f"[DB] Supabase unavailable — falling back to in-memory: {exc}")
        _client = None
        _db_available = False
    return _client


def is_available() -> bool:
    """Return True if Supabase is configured and reachable."""
    _get_client()
    return _db_available


# ══════════════════════════════════════════════════════════════════════════════
# In-memory fallback stores (used when Supabase is not configured)
# ══════════════════════════════════════════════════════════════════════════════

_MEM_CAMPAIGNS:    Dict[str, dict] = {}
_MEM_CONNECTIONS:  Dict[str, dict] = {
    "conn-default-1": {
        "id": "conn-default-1",
        "name": "Acme SupportBot (demo)",
        "provider": "Custom REST API",
        "endpoint": "http://localhost:8000/demo/target/raw",
        "api_key": "demo-key",
        "status": "connected",
    }
}
_MEM_SCHEDULES:    Dict[str, dict] = {}
_MEM_NOTIF:        dict = {
    "email":     {"primary": "", "cc": "", "on_complete": True, "on_critical": True, "weekly_digest": False},
    "slack":     {"webhook_url": "", "channel": "#security-alerts", "on_critical": True, "on_complete": False},
    "pagerduty": {"webhook_url": "", "routing_key": ""},
}


# ══════════════════════════════════════════════════════════════════════════════
# CAMPAIGNS
# ══════════════════════════════════════════════════════════════════════════════

def save_campaign(campaign_dict: dict) -> None:
    """
    Upsert a campaign. campaign_dict must have a 'run_id' key.
    Called after every campaign update (status change, new attempts, completion).
    """
    run_id = campaign_dict["run_id"]
    # Always keep in-memory mirror for SSE / fast status reads
    _MEM_CAMPAIGNS[run_id] = campaign_dict

    client = _get_client()
    if not client:
        return
    try:
        client.table("campaigns").upsert({
            "run_id":       run_id,
            "target_name":  campaign_dict.get("target", ""),
            "target_url":   campaign_dict.get("target_url", ""),
            "status":       campaign_dict.get("scan_status", "running"),
            "intensity":    campaign_dict.get("intensity", "full"),
            "score":        campaign_dict.get("score", 0),
            "started_at":   campaign_dict.get("date", ""),
            "completed_at": campaign_dict.get("completed_at", None),
            "data":         json.dumps(campaign_dict),
        }).execute()
    except Exception as exc:
        print(f"[DB] save_campaign error: {exc}")


def load_campaign(run_id: str) -> Optional[dict]:
    """Return the full campaign dict or None."""
    # Check in-memory first (fast path for active runs)
    if run_id in _MEM_CAMPAIGNS:
        return _MEM_CAMPAIGNS[run_id]

    client = _get_client()
    if not client:
        return None
    try:
        res = client.table("campaigns").select("data").eq("run_id", run_id).single().execute()
        if res.data:
            row = json.loads(res.data["data"]) if isinstance(res.data["data"], str) else res.data["data"]
            _MEM_CAMPAIGNS[run_id] = row
            return row
    except Exception as exc:
        print(f"[DB] load_campaign error: {exc}")
    return None


def load_all_campaigns() -> List[dict]:
    """Return all campaign summary dicts, newest first."""
    client = _get_client()
    if not client:
        return list(_MEM_CAMPAIGNS.values())
    try:
        res = (
            client.table("campaigns")
            .select("data")
            .order("started_at", desc=True)
            .execute()
        )
        rows = []
        for r in (res.data or []):
            raw = r["data"]
            row = json.loads(raw) if isinstance(raw, str) else raw
            _MEM_CAMPAIGNS[row.get("run_id", "")] = row
            rows.append(row)
        return rows
    except Exception as exc:
        print(f"[DB] load_all_campaigns error: {exc}")
        return list(_MEM_CAMPAIGNS.values())


def delete_campaign(run_id: str) -> None:
    """Delete a campaign from both stores."""
    _MEM_CAMPAIGNS.pop(run_id, None)
    client = _get_client()
    if not client:
        return
    try:
        client.table("campaigns").delete().eq("run_id", run_id).execute()
    except Exception as exc:
        print(f"[DB] delete_campaign error: {exc}")


# ══════════════════════════════════════════════════════════════════════════════
# CONNECTIONS
# ══════════════════════════════════════════════════════════════════════════════

def save_connection(conn: dict) -> None:
    """Upsert a target connection."""
    _MEM_CONNECTIONS[conn["id"]] = conn
    client = _get_client()
    if not client:
        return
    try:
        client.table("connections").upsert({
            "id":       conn["id"],
            "name":     conn.get("name", ""),
            "provider": conn.get("provider", ""),
            "endpoint": conn.get("endpoint", ""),
            "api_key":  conn.get("api_key", ""),
            "status":   conn.get("status", "connected"),
        }).execute()
    except Exception as exc:
        print(f"[DB] save_connection error: {exc}")


def load_all_connections() -> List[dict]:
    """Return all saved connections."""
    client = _get_client()
    if not client:
        return list(_MEM_CONNECTIONS.values())
    try:
        res = client.table("connections").select("*").order("name").execute()
        rows = {}
        for r in (res.data or []):
            rows[r["id"]] = r
        # Merge with in-memory (in-memory wins for unsaved items)
        merged = {**rows, **_MEM_CONNECTIONS}
        _MEM_CONNECTIONS.clear()
        _MEM_CONNECTIONS.update(merged)
        return list(merged.values())
    except Exception as exc:
        print(f"[DB] load_all_connections error: {exc}")
        return list(_MEM_CONNECTIONS.values())


def delete_connection(conn_id: str) -> None:
    """Delete a connection."""
    _MEM_CONNECTIONS.pop(conn_id, None)
    client = _get_client()
    if not client:
        return
    try:
        client.table("connections").delete().eq("id", conn_id).execute()
    except Exception as exc:
        print(f"[DB] delete_connection error: {exc}")


# ══════════════════════════════════════════════════════════════════════════════
# SCHEDULES
# ══════════════════════════════════════════════════════════════════════════════

def save_schedule(schedule: dict) -> None:
    """Upsert a scan schedule (keyed by conn_id)."""
    _MEM_SCHEDULES[schedule["conn_id"]] = schedule
    client = _get_client()
    if not client:
        return
    try:
        client.table("schedules").upsert({
            "conn_id":     schedule["conn_id"],
            "target_name": schedule.get("target_name", ""),
            "frequency":   schedule.get("frequency", "weekly"),
            "run_at_utc":  schedule.get("run_at_utc", "02:00"),
            "day_of_week": schedule.get("day_of_week", "Tuesday"),
            "intensity":   schedule.get("intensity", "full"),
        }).execute()
    except Exception as exc:
        print(f"[DB] save_schedule error: {exc}")


def load_all_schedules() -> List[dict]:
    """Return all schedules."""
    client = _get_client()
    if not client:
        return list(_MEM_SCHEDULES.values())
    try:
        res = client.table("schedules").select("*").execute()
        for r in (res.data or []):
            _MEM_SCHEDULES[r["conn_id"]] = r
        return list(_MEM_SCHEDULES.values())
    except Exception as exc:
        print(f"[DB] load_all_schedules error: {exc}")
        return list(_MEM_SCHEDULES.values())


# ══════════════════════════════════════════════════════════════════════════════
# NOTIFICATION SETTINGS
# ══════════════════════════════════════════════════════════════════════════════

def save_notif_settings(settings: dict) -> None:
    """
    Upsert notification settings. Stored as a single row with id='default'.
    settings should be the full NOTIF_SETTINGS dict.
    """
    _MEM_NOTIF.clear()
    _MEM_NOTIF.update(settings)
    client = _get_client()
    if not client:
        return
    try:
        client.table("notif_settings").upsert({
            "id":   "default",
            "data": json.dumps(settings),
        }).execute()
    except Exception as exc:
        print(f"[DB] save_notif_settings error: {exc}")


def load_notif_settings() -> dict:
    """Return notification settings dict."""
    client = _get_client()
    if not client:
        return _MEM_NOTIF
    try:
        res = client.table("notif_settings").select("data").eq("id", "default").single().execute()
        if res.data:
            raw = res.data["data"]
            loaded = json.loads(raw) if isinstance(raw, str) else raw
            _MEM_NOTIF.clear()
            _MEM_NOTIF.update(loaded)
            return _MEM_NOTIF
    except Exception:
        pass
    return _MEM_NOTIF


# ══════════════════════════════════════════════════════════════════════════════
# UTILITY
# ══════════════════════════════════════════════════════════════════════════════

def ping() -> dict:
    """
    Health check — returns db status dict.
    Called by /api/health and start.py startup check.
    """
    client = _get_client()
    if not client:
        mode = "memory" if not SUPABASE_URL else "unavailable"
        return {
            "mode":      mode,
            "connected": False,
            "url":       SUPABASE_URL or "(not configured)",
        }
    return {
        "mode":      "supabase",
        "connected": True,
        "url":       SUPABASE_URL,
    }
