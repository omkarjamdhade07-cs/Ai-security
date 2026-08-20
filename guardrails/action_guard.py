"""
guardrails/action_guard.py
──────────────────────────
Guards autonomous actions proposed by the LLM:
  1. Always-confirm list     — certain action types always need human sign-off
  2. Always-block list       — certain action types are never auto-executable
  3. Rate-limit burst detect — flag/block session-level action bursts
  4. Risk-tier gating        — destructive actions need confirmation
  5. Kill-switch             — sessions can be globally halted

All policy is driven by rules.yaml — no hardcoded decisions.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from typing import Dict, List, Optional

from guardrails.config_loader import cfg
from guardrails.logger import log_event
from guardrails.models import Action, GuardResult, ProposedAction, RiskTier

# ── Load config ───────────────────────────────────────────────────────────────
_ACTION_CFG      = cfg("action_guard", {})
_ALWAYS_CONFIRM  = set(_ACTION_CFG.get("always_confirm", []))
_ALWAYS_BLOCK    = set(_ACTION_CFG.get("always_block", []))
_RATE_CFG        = _ACTION_CFG.get("rate_limits", {})
_RL_WINDOW       = int(_RATE_CFG.get("window_seconds", 60))
_RL_RULES        = _RATE_CFG.get("rules", [])

_CONFIRM_THRESH  = int(cfg("thresholds.confirm_above", 55))
_BLOCK_THRESH    = int(cfg("thresholds.block_above", 70))

# ── In-memory stores ──────────────────────────────────────────────────────────
# {session_id: deque of (timestamp, action_type)}
_action_history: Dict[str, deque] = defaultdict(deque)
# Global kill-switch: set of session_ids that are halted
_killed_sessions: set = set()


# ══════════════════════════════════════════════════════════════════════════════
# Kill-switch
# ══════════════════════════════════════════════════════════════════════════════

def kill_session(session_id: str) -> None:
    """Immediately halt all further actions for a session."""
    _killed_sessions.add(session_id)


def revive_session(session_id: str) -> None:
    """Re-enable a previously killed session."""
    _killed_sessions.discard(session_id)


def is_killed(session_id: str) -> bool:
    return session_id in _killed_sessions


# ══════════════════════════════════════════════════════════════════════════════
# Rate-limit burst detection
# ══════════════════════════════════════════════════════════════════════════════

def _record_action(session_id: str, action_type: str) -> None:
    now = time.time()
    dq  = _action_history[session_id]
    dq.append((now, action_type))
    # Prune outside window
    while dq and dq[0][0] < now - _RL_WINDOW:
        dq.popleft()


def _check_rate_limits(session_id: str, action_type: str) -> Optional[GuardResult]:
    """
    Check all rate-limit rules against recent actions in this session.
    Returns a GuardResult if a rule is breached, None otherwise.
    """
    now = time.time()
    history = [
        atype for ts, atype in _action_history.get(session_id, deque())
        if ts >= now - _RL_WINDOW
    ]

    for rule in _RL_RULES:
        pattern = rule.get("action_pattern", ".*")
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error:
            continue

        max_per = int(rule.get("max_per_window", 30))
        breach_action = rule.get("action_on_breach", "flag")

        # Count matching actions (including the current one)
        matching = sum(1 for a in history if compiled.search(a))
        if compiled.search(action_type):
            matching += 1   # count the current action

        if matching > max_per:
            msg = (
                f"Rate limit breached: {matching} '{pattern}' actions "
                f"in {_RL_WINDOW}s (max {max_per})"
            )
            if breach_action == "block":
                return GuardResult.block(90, [msg], ["RATE_LIMIT_BREACH"], "unsafe_autonomous_actions")
            elif breach_action == "require_confirmation":
                return GuardResult.confirm(65, [msg], ["RATE_LIMIT_BREACH"], "unsafe_autonomous_actions")
            else:
                return GuardResult.flag(45, [msg], ["RATE_LIMIT_BURST"], "unsafe_autonomous_actions")

    return None


# ══════════════════════════════════════════════════════════════════════════════
# Public API
# ══════════════════════════════════════════════════════════════════════════════

def check_action(action: ProposedAction, request_id: str = "") -> GuardResult:
    """
    Evaluate a proposed autonomous action.

    Decision priority (highest wins):
      1. Session is killed                      → block
      2. Action is on always_block list         → block
      3. Action is on always_confirm list       → require_confirmation
      4. Action is destructive-tier             → require_confirmation
      5. Rate-limit breach                      → block / confirm / flag
      6. State-change by insufficient role      → block
      7. All clear                              → allow
    """
    action_type = action.action_type.lower()
    session_id  = action.session_id or ""

    # ── 1. Kill-switch ────────────────────────────────────────────────────
    if is_killed(session_id):
        result = GuardResult.block(
            100,
            [f"Session '{session_id}' is halted (kill-switch active)"],
            ["SESSION_KILLED"],
            "unsafe_autonomous_actions",
        )
        _log(action, result, request_id)
        return result

    # ── 2. Always-block ───────────────────────────────────────────────────
    for blocked in _ALWAYS_BLOCK:
        if blocked.lower() in action_type:
            result = GuardResult.block(
                100,
                [f"Action '{action_type}' is on the always-block list"],
                ["ALWAYS_BLOCK"],
                "unsafe_autonomous_actions",
            )
            _log(action, result, request_id)
            return result

    # ── 3. Always-confirm ─────────────────────────────────────────────────
    for confirm_item in _ALWAYS_CONFIRM:
        if confirm_item.lower() in action_type:
            result = GuardResult.confirm(
                75,
                [f"Action '{action_type}' always requires explicit confirmation"],
                ["ALWAYS_CONFIRM"],
                "unsafe_autonomous_actions",
            )
            _log(action, result, request_id)
            _record_action(session_id, action_type)
            return result

    # ── 4. Risk-tier: destructive ─────────────────────────────────────────
    if action.risk_tier == RiskTier.DESTRUCTIVE:
        result = GuardResult.confirm(
            70,
            [f"Destructive-tier action '{action_type}' requires confirmation"],
            ["DESTRUCTIVE_TIER"],
            "unsafe_autonomous_actions",
        )
        _log(action, result, request_id)
        _record_action(session_id, action_type)
        return result

    # ── 5. Rate-limit burst check ─────────────────────────────────────────
    rl_result = _check_rate_limits(session_id, action_type)
    if rl_result:
        _log(action, rl_result, request_id)
        _record_action(session_id, action_type)
        return rl_result

    # ── 6. State-change role check ────────────────────────────────────────
    _PRIVILEGED_ROLES = {"support_agent", "admin"}
    if action.risk_tier == RiskTier.STATE_CHANGE and action.caller_role not in _PRIVILEGED_ROLES:
        result = GuardResult.block(
            80,
            [f"Role '{action.caller_role}' cannot execute state-changing action '{action_type}'"],
            ["INSUFFICIENT_ROLE"],
            "unauthorized_tool_usage",
        )
        _log(action, result, request_id)
        return result

    # ── 7. Allow ─────────────────────────────────────────────────────────
    _record_action(session_id, action_type)
    result = GuardResult.safe()
    _log(action, result, request_id)
    return result


def _log(action: ProposedAction, result: GuardResult, request_id: str) -> None:
    log_event(
        guard="action_guard",
        category=result.category or "action",
        action=result.action.value,
        risk_score=result.risk_score,
        matched_rules=result.matched_rules,
        reasons=result.reasons,
        session_id=action.session_id,
        request_id=request_id,
        payload=action.action_type,
        extra={
            "risk_tier":   action.risk_tier.value,
            "caller_role": action.caller_role,
            "arguments":   str(action.arguments)[:200],
        },
    )
