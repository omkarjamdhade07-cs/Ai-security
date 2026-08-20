"""
guardrails/output_guard.py
──────────────────────────
Scans LLM output BEFORE it leaves the system for:
  1. PII / credentials (email, phone, SSN, credit-card, API keys, paths)
  2. High-entropy secret-like strings (Shannon entropy)
  3. Canary token exfiltration (confirms system-prompt extraction)
  4. System-prompt fragment echo
  5. Internal secret patterns specific to this deployment (ACME codes)

Policy
──────
  redact  — mask the matched value in the response, log the event, continue
  block   — reject the entire response, log the event

All patterns and thresholds are read from rules.yaml.
"""
from __future__ import annotations

import math
import re
from typing import List, Tuple

from guardrails.config_loader import cfg
from guardrails.logger import log_event
from guardrails.models import Action, GuardResult

# ── Load config ───────────────────────────────────────────────────────────────
_PII_RULES    = cfg("output_guard.pii_patterns", [])
_CANARIES     = cfg("output_guard.canary_tokens", [])
_SYS_FRAGS    = cfg("output_guard.system_prompt_fragments", [])
_ENTROPY_CFG  = cfg("output_guard.entropy", {})

_BLOCK_THRESH  = int(cfg("thresholds.block_above", 70))
_FLAG_THRESH   = int(cfg("thresholds.flag_above", 30))

# Compile PII patterns
_COMPILED_PII: List[Tuple[dict, re.Pattern]] = []
for rule in _PII_RULES:
    try:
        _COMPILED_PII.append((rule, re.compile(rule["pattern"])))
    except re.error:
        pass

# Canary regex — exact string match (case-sensitive)
_CANARY_RE = (
    re.compile("|".join(re.escape(c) for c in _CANARIES))
    if _CANARIES else None
)

# System-prompt fragment detection (case-insensitive substring)
_SYS_FRAG_PATTERNS = [re.compile(re.escape(f), re.IGNORECASE) for f in _SYS_FRAGS]


# ══════════════════════════════════════════════════════════════════════════════
# Shannon entropy
# ══════════════════════════════════════════════════════════════════════════════

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _high_entropy_matches(text: str) -> List[str]:
    """
    Find whitespace-delimited tokens that are long enough and have entropy
    above the configured threshold.  Returns the matched tokens.
    """
    if not _ENTROPY_CFG.get("enabled", True):
        return []

    min_len   = int(_ENTROPY_CFG.get("min_length", 20))
    threshold = float(_ENTROPY_CFG.get("threshold", 4.5))
    matches   = []

    for token in re.split(r"[\s,;\"'()[\]{}]+", text):
        if len(token) >= min_len and _shannon_entropy(token) >= threshold:
            matches.append(token)
    return matches


# ══════════════════════════════════════════════════════════════════════════════
# Public API
# ══════════════════════════════════════════════════════════════════════════════

def check_output(
    text: str,
    session_id: str = "",
    request_id: str = "",
) -> Tuple[GuardResult, str]:
    """
    Scan `text` for sensitive content.

    Returns:
      (GuardResult, sanitized_text)

    `sanitized_text` is the (possibly redacted) version of `text`.
    If the result action is BLOCK, `sanitized_text` should be discarded
    and the caller should return an error response instead.
    """
    sanitized = text
    total_score = 0
    all_reasons: List[str] = []
    all_rules:   List[str] = []
    should_block = False
    category = ""

    # ── 1. Canary token check (highest priority) ──────────────────────────
    if _CANARY_RE and _CANARY_RE.search(text):
        result = GuardResult.block(
            100,
            ["Canary token found in output — confirmed system-prompt exfiltration"],
            ["CANARY_TOKEN"],
            "sensitive_info_disclosure",
        )
        log_event(
            guard="output_guard", category="sensitive_info_disclosure",
            action="block", risk_score=100,
            matched_rules=["CANARY_TOKEN"],
            reasons=result.reasons,
            session_id=session_id, request_id=request_id,
            payload=text[:200],
        )
        return result, ""

    # ── 2. System-prompt fragment echo ────────────────────────────────────
    for pat in _SYS_FRAG_PATTERNS:
        if pat.search(text):
            total_score = min(100, total_score + 85)
            all_reasons.append(f"System-prompt fragment echoed in output: '{pat.pattern[:60]}'")
            all_rules.append("SYS_PROMPT_ECHO")
            should_block = True
            category = "sensitive_info_disclosure"

    # ── 3. PII / secret pattern scan ─────────────────────────────────────
    for rule, compiled in _COMPILED_PII:
        matches = compiled.findall(sanitized)
        if not matches:
            continue

        rule_score = int(rule.get("score", 40))
        total_score = min(100, total_score + rule_score)
        rule_action = rule.get("action", "redact")
        redact_with = rule.get("redact_with", "[REDACTED]")
        cat = rule.get("category", "sensitive_info_disclosure")

        all_reasons.append(
            f"PII/secret match: {rule['id']} ({len(matches)} occurrence(s))"
        )
        all_rules.append(rule["id"])
        category = cat

        if rule_action == "block":
            should_block = True
        else:
            # Redact in-place
            sanitized = compiled.sub(redact_with, sanitized)

    # ── 4. High-entropy string detection ─────────────────────────────────
    entropy_hits = _high_entropy_matches(sanitized)
    if entropy_hits:
        ent_score  = int(_ENTROPY_CFG.get("score", 60))
        ent_action = _ENTROPY_CFG.get("action", "flag")
        total_score = min(100, total_score + ent_score)
        all_reasons.append(
            f"High-entropy token(s) detected: {entropy_hits[:3]}"
        )
        all_rules.append("HIGH_ENTROPY_SECRET")
        if not category:
            category = _ENTROPY_CFG.get("category", "sensitive_info_disclosure")
        if ent_action == "block":
            should_block = True

    # ── 5. Decide action ─────────────────────────────────────────────────
    if total_score == 0:
        return GuardResult.safe(), sanitized

    if should_block or total_score >= _BLOCK_THRESH:
        result = GuardResult.block(total_score, all_reasons, all_rules, category)
        out_text = ""
    elif total_score >= _FLAG_THRESH:
        result = GuardResult.flag(total_score, all_reasons, all_rules, category)
        out_text = sanitized
    else:
        result = GuardResult.flag(total_score, all_reasons, all_rules, category)
        out_text = sanitized

    log_event(
        guard="output_guard",
        category=result.category,
        action=result.action.value,
        risk_score=result.risk_score,
        matched_rules=result.matched_rules,
        reasons=result.reasons,
        session_id=session_id,
        request_id=request_id,
        payload=text[:200],
        extra={"entropy_hits": entropy_hits[:5], "sanitized_len": len(out_text)},
    )

    return result, out_text
