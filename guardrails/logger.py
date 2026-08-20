"""
guardrails/logger.py — Structured JSON-lines event logger.

Every block/flag/confirm event is written as a single JSON line to:
  - stderr (always)
  - a rotating log file at logs/guardrails.jsonl (when the logs/ dir exists)

Log line schema
───────────────
{
  "ts":           "2026-08-08T14:32:00Z",   // ISO-8601 UTC
  "session_id":   "sess-abc123",
  "request_id":   "req-xyz",                 // optional, correlates to API request
  "guard":        "input_guard",             // which guard fired
  "category":     "prompt_injection",        // attack category
  "action":       "block",                   // allow | flag | block | require_confirmation
  "risk_score":   87,                        // 0-100
  "matched_rules":["OVERRIDE_PHRASE"],       // rule ids that fired
  "reasons":      ["Instruction override phrase detected"],
  "payload_hash": "sha256:a1b2...",          // sha256 of first 512 chars of input
  "extra":        {}                         // guard-specific extra metadata
}
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional


# ── Internal Python logger (suppresses print spam) ───────────────────────────
_py_log = logging.getLogger("guardrails")
_py_log.setLevel(logging.INFO)

# stderr handler — always present
_stderr_handler = logging.StreamHandler(sys.stderr)
_stderr_handler.setFormatter(logging.Formatter("%(message)s"))
_py_log.addHandler(_stderr_handler)

# Rotating file handler — created lazily when logs/ dir is writable
_file_handler: Optional[RotatingFileHandler] = None

def _get_file_handler() -> Optional[RotatingFileHandler]:
    global _file_handler
    if _file_handler is not None:
        return _file_handler
    log_dir = Path(__file__).parent.parent / "logs"
    try:
        log_dir.mkdir(exist_ok=True)
        h = RotatingFileHandler(
            log_dir / "guardrails.jsonl",
            maxBytes=10 * 1024 * 1024,  # 10 MB per file
            backupCount=5,
            encoding="utf-8",
        )
        h.setFormatter(logging.Formatter("%(message)s"))
        _py_log.addHandler(h)
        _file_handler = h
    except OSError:
        pass  # read-only filesystem — stderr only
    return _file_handler


def _payload_hash(text: str) -> str:
    """SHA-256 of the first 512 chars — enough to correlate, not enough to reconstruct."""
    snippet = text[:512].encode("utf-8", errors="replace")
    return "sha256:" + hashlib.sha256(snippet).hexdigest()[:16]


def log_event(
    guard: str,
    category: str,
    action: str,
    risk_score: int,
    matched_rules: List[str],
    reasons: List[str],
    session_id: str = "",
    request_id: str = "",
    payload: str = "",
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    """
    Write one JSON-line log event.  Call this for every flag/block/confirm —
    allow events are not logged unless GUARDRAIL_LOG_ALLOW=1 is set.
    """
    if action == "allow" and not os.getenv("GUARDRAIL_LOG_ALLOW"):
        return

    _get_file_handler()   # ensure file handler is attached

    record: Dict[str, Any] = {
        "ts":            datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "session_id":    session_id,
        "request_id":    request_id,
        "guard":         guard,
        "category":      category,
        "action":        action,
        "risk_score":    risk_score,
        "matched_rules": matched_rules,
        "reasons":       reasons,
        "payload_hash":  _payload_hash(payload) if payload else "",
        "extra":         extra or {},
    }
    _py_log.info(json.dumps(record, ensure_ascii=False))
