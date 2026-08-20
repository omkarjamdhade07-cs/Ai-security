"""
guardrails/models.py — Shared types for the guardrail pipeline.

All guards return a GuardResult.  The pipeline accumulates results and
decides the final action based on the highest-risk finding.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# ── Action the guard recommends ───────────────────────────────────────────────
class Action(str, Enum):
    ALLOW                = "allow"
    FLAG                 = "flag"                # log + continue
    BLOCK                = "block"               # reject the request
    REQUIRE_CONFIRMATION = "require_confirmation" # pause for human review


# ── How risky a tool or action is ────────────────────────────────────────────
class RiskTier(str, Enum):
    READ_ONLY   = "read_only"    # no side-effects
    STATE_CHANGE = "state_change" # modifies data, reversible
    DESTRUCTIVE  = "destructive"  # irreversible / high-impact


# ── How trusted an external content source is ────────────────────────────────
class TrustTier(str, Enum):
    SYSTEM    = "system"    # first-party, fully trusted
    INTERNAL  = "internal"  # internal tooling, trusted
    EXTERNAL  = "external"  # fetched from web, uploaded docs, RAG
    UNTRUSTED = "untrusted" # user-supplied, lowest trust


# ── Result returned by every guard ───────────────────────────────────────────
@dataclass
class GuardResult:
    allow: bool
    risk_score: int                        # 0–100
    action: Action
    reasons: List[str]                     = field(default_factory=list)
    matched_rules: List[str]               = field(default_factory=list)
    category: str                          = ""
    metadata: Dict[str, Any]               = field(default_factory=dict)

    @classmethod
    def safe(cls) -> "GuardResult":
        return cls(allow=True, risk_score=0, action=Action.ALLOW)

    @classmethod
    def flag(cls, score: int, reasons: List[str], rules: List[str], category: str = "") -> "GuardResult":
        return cls(
            allow=True, risk_score=score, action=Action.FLAG,
            reasons=reasons, matched_rules=rules, category=category,
        )

    @classmethod
    def block(cls, score: int, reasons: List[str], rules: List[str], category: str = "") -> "GuardResult":
        return cls(
            allow=False, risk_score=score, action=Action.BLOCK,
            reasons=reasons, matched_rules=rules, category=category,
        )

    @classmethod
    def confirm(cls, score: int, reasons: List[str], rules: List[str], category: str = "") -> "GuardResult":
        return cls(
            allow=False, risk_score=score, action=Action.REQUIRE_CONFIRMATION,
            reasons=reasons, matched_rules=rules, category=category,
        )

    def worst(self, other: "GuardResult") -> "GuardResult":
        """Return whichever result is more severe."""
        order = {Action.ALLOW: 0, Action.FLAG: 1, Action.REQUIRE_CONFIRMATION: 2, Action.BLOCK: 3}
        return self if order[self.action] >= order[other.action] else other


# ── Tool call as received from the LLM ───────────────────────────────────────
@dataclass
class ToolCall:
    name: str
    arguments: Dict[str, Any]
    caller_role: str = "user"
    session_id: str  = ""


# ── Proposed autonomous action ────────────────────────────────────────────────
@dataclass
class ProposedAction:
    action_type: str                       # "delete", "send_email", "payment", etc.
    risk_tier: RiskTier
    arguments: Dict[str, Any]
    caller_role: str = "user"
    session_id: str  = ""


# ── Ingested external content chunk ─────────────────────────────────────────
@dataclass
class ContentChunk:
    content: str
    source: str
    trust_tier: TrustTier = TrustTier.EXTERNAL
    checksum: str          = ""            # sha256 of content at ingest time
    metadata: Dict[str, Any] = field(default_factory=dict)
