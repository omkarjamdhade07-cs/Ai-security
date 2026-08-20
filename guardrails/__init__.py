"""
guardrails — AI Chatbot Security Guardrail Middleware
Team Mavericks AI Security Testing Platform

Pipeline:
    Request
      -> InputGuard   (prompt injection, jailbreaks, indirect manipulation)
      -> ToolGuard    (allowlist, schema validation, risk-tier enforcement)
      -> LLM call
      -> OutputGuard  (PII/secret detection, canary token check)
      -> ActionGuard  (risk-tier gating, rate limiting, kill-switch)
    -> Response
"""
from guardrails.pipeline import GuardrailPipeline, run_guarded

__all__ = ["GuardrailPipeline", "run_guarded"]
