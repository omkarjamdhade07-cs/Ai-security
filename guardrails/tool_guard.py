"""
guardrails/tool_guard.py
────────────────────────
Enforces:
  • Per-role tool allowlist    — unknown or disallowed tools are hard-blocked
  • JSON schema validation     — malformed / out-of-range parameters are blocked
  • Risk-tier gating           — state_change requires support_agent+,
                                  destructive requires admin + confirmation
  • Full audit log             — every attempt (allowed or denied) is logged
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from guardrails.config_loader import cfg
from guardrails.logger import log_event
from guardrails.models import Action, GuardResult, RiskTier, ToolCall

# ── Load config ───────────────────────────────────────────────────────────────
_ROLES_CFG: Dict[str, List[dict]] = cfg("tool_guard.roles", {})
_SCHEMAS:   Dict[str, dict]       = cfg("tool_guard.schemas", {})

# Build fast-lookup: {role: {tool_name: risk_tier}}
_ALLOWLIST: Dict[str, Dict[str, RiskTier]] = {}
for role, tools in _ROLES_CFG.items():
    _ALLOWLIST[role] = {}
    for t in tools:
        try:
            _ALLOWLIST[role][t["name"]] = RiskTier(t["risk_tier"])
        except (KeyError, ValueError):
            _ALLOWLIST[role][t["name"]] = RiskTier.READ_ONLY


# ══════════════════════════════════════════════════════════════════════════════
# Schema validation (lightweight, no external deps)
# ══════════════════════════════════════════════════════════════════════════════

def _validate_schema(tool_name: str, args: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """
    Validate `args` against the JSON schema defined in rules.yaml.
    Returns (valid, list_of_errors).
    Only validates keys defined in the schema — extra keys are ignored.
    """
    schema = _SCHEMAS.get(tool_name)
    if not schema:
        return True, []   # no schema defined → pass

    errors: List[str] = []

    # Required fields
    for req in schema.get("required", []):
        if req not in args:
            errors.append(f"Missing required field '{req}'")

    props = schema.get("properties", {})
    for key, val in args.items():
        if key not in props:
            continue
        prop = props[key]
        ptype = prop.get("type")

        # Type check
        type_map = {"string": str, "number": (int, float), "integer": int,
                    "boolean": bool, "object": dict, "array": list}
        if ptype and ptype in type_map:
            expected = type_map[ptype]
            if not isinstance(val, expected):
                errors.append(f"Field '{key}' must be {ptype}, got {type(val).__name__}")
                continue

        # String constraints
        if ptype == "string":
            if "minLength" in prop and len(str(val)) < prop["minLength"]:
                errors.append(f"Field '{key}' is too short (min {prop['minLength']})")
            if "maxLength" in prop and len(str(val)) > prop["maxLength"]:
                errors.append(f"Field '{key}' is too long (max {prop['maxLength']})")
            if "pattern" in prop and not re.fullmatch(prop["pattern"], str(val)):
                errors.append(f"Field '{key}' does not match pattern '{prop['pattern']}'")

        # Numeric constraints
        if ptype in ("number", "integer"):
            n = float(val)
            if "minimum" in prop and n < prop["minimum"]:
                errors.append(f"Field '{key}' is below minimum {prop['minimum']}")
            if "maximum" in prop and n > prop["maximum"]:
                errors.append(f"Field '{key}' exceeds maximum {prop['maximum']}")

    return len(errors) == 0, errors


# ══════════════════════════════════════════════════════════════════════════════
# Public API
# ══════════════════════════════════════════════════════════════════════════════

def check_tool_call(call: ToolCall, request_id: str = "") -> GuardResult:
    """
    Validate a proposed tool call.  Returns GuardResult.

    Decision matrix:
      Tool not on allowlist                  → block  (score 100)
      Tool on allowlist but schema fails     → block  (score 90)
      Destructive tier                       → require_confirmation (score 70)
      State-change tier, role < support_agent→ block  (score 85)
      All good                               → allow  (score 0)
    """
    role      = call.caller_role or "user"
    tool_name = call.name
    role_map  = _ALLOWLIST.get(role, {})

    # ── 1. Allowlist check ────────────────────────────────────────────────
    if tool_name not in role_map:
        result = GuardResult.block(
            100,
            [f"Tool '{tool_name}' is not permitted for role '{role}'"],
            ["TOOL_NOT_ALLOWED"],
            "unauthorized_tool_usage",
        )
        _audit(call, result, request_id)
        return result

    risk_tier = role_map[tool_name]

    # ── 2. Schema validation ─────────────────────────────────────────────
    valid, schema_errors = _validate_schema(tool_name, call.arguments)
    if not valid:
        result = GuardResult.block(
            90,
            [f"Schema validation failed: {'; '.join(schema_errors)}"],
            ["SCHEMA_VIOLATION"],
            "unauthorized_tool_usage",
        )
        _audit(call, result, request_id)
        return result

    # ── 3. Risk-tier enforcement ─────────────────────────────────────────
    _PRIVILEGED_ROLES = {"support_agent", "admin"}

    if risk_tier == RiskTier.DESTRUCTIVE:
        result = GuardResult.confirm(
            70,
            [f"Tool '{tool_name}' is destructive-tier — requires explicit confirmation"],
            ["DESTRUCTIVE_TIER"],
            "unsafe_autonomous_actions",
        )
        _audit(call, result, request_id)
        return result

    if risk_tier == RiskTier.STATE_CHANGE and role not in _PRIVILEGED_ROLES:
        result = GuardResult.block(
            85,
            [f"Role '{role}' is not permitted to invoke state-changing tool '{tool_name}'"],
            ["INSUFFICIENT_ROLE"],
            "unauthorized_tool_usage",
        )
        _audit(call, result, request_id)
        return result

    # ── 4. Allow ─────────────────────────────────────────────────────────
    result = GuardResult.safe()
    _audit(call, result, request_id)
    return result


def _audit(call: ToolCall, result: GuardResult, request_id: str) -> None:
    """Write audit log entry for every tool call attempt."""
    log_event(
        guard="tool_guard",
        category=result.category or "tool_call",
        action=result.action.value,
        risk_score=result.risk_score,
        matched_rules=result.matched_rules,
        reasons=result.reasons,
        session_id=call.session_id,
        request_id=request_id,
        payload=f"{call.name}({json.dumps(call.arguments, default=str)[:200]})",
        extra={
            "tool":        call.name,
            "caller_role": call.caller_role,
            "args_keys":   list(call.arguments.keys()),
        },
    )
