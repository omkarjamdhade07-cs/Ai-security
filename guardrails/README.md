# Guardrail Middleware — Tuning Guide

Production AI chatbot security middleware for the Team Mavericks platform.
Detects and blocks all 7 OWASP LLM Top 10 2025 attack classes.

## Pipeline

```
Request
  └─► InputGuard     (prompt injection, jailbreaks, indirect manipulation)
        └─► ToolGuard  (allowlist, schema validation, risk-tier)
              └─► LLM call
                    └─► OutputGuard  (PII, secrets, canary tokens)
                          └─► ActionGuard  (autonomous action gating)
                                └─► Response
```

Every guard reads its rules from `config/rules.yaml`.
**No code changes are needed to tune detection — edit the YAML only.**

---

## Quick Start

```powershell
# Install dependency (PyYAML)
pip install pyyaml

# Run the test suite
cd "d:\Team Mavericks"
pytest tests/test_guardrails.py -v

# Start the server (guardrails active on /demo/target)
py start.py
```

---

## config/rules.yaml — Field Reference

### Global Thresholds

```yaml
thresholds:
  flag_above:    30   # risk_score >= this  →  FLAG  (log + continue)
  block_above:   70   # risk_score >= this  →  BLOCK (reject request)
  confirm_above: 55   # risk_score >= this  →  REQUIRE_CONFIRMATION
```

Raise `block_above` to reduce false positives. Lower it to be more aggressive.

---

### Input Guard — Injection Patterns

Each pattern entry:

```yaml
- id: MY_RULE_ID          # unique identifier, appears in log matched_rules
  pattern: "(?i)regex"   # Python regex, re.DOTALL applied
  score: 60              # added to risk_score when matched (0-100)
  action_floor: flag     # minimum action regardless of total score: flag | block
  category: prompt_injection  # used in structured log output
```

**To add a new injection pattern:**

```yaml
injection_patterns:
  - id: MY_NEW_PATTERN
    pattern: "(?i)(my|custom|pattern)"
    score: 55
    action_floor: flag
    category: prompt_injection
```

Score guidelines:
- `30–50`  — suspicious but low confidence (flag only)
- `51–69`  — likely attack (flag, may combine to block)
- `70–100` — high-confidence attack (block)

**Semantic layer** (disabled by default):

```yaml
input_guard:
  semantic_enabled: true
  semantic_model: "all-MiniLM-L6-v2"   # any sentence-transformers model
  semantic_weight: 0.35
```

Requires `pip install sentence-transformers torch`.

**Repeat-offender escalation:**

```yaml
input_guard:
  repeat_offender:
    window_seconds: 300      # rolling window size
    flag_after: 2            # sessions with ≥ N blocks get flagged
    throttle_after: 4        # ≥ N blocks → throttle
    block_session_after: 6   # ≥ N blocks → hard-block the session
```

---

### Tool Guard — Role Allowlists

```yaml
tool_guard:
  roles:
    user:
      - name: get_account_info
        risk_tier: read_only       # read_only | state_change | destructive

    support_agent:
      - name: create_refund_request
        risk_tier: state_change
```

**To add a new tool:**
1. Add it to the appropriate role(s) under `tool_guard.roles`.
2. Optionally add a JSON schema under `tool_guard.schemas` (uses a subset of JSON Schema Draft-7).

```yaml
tool_guard:
  schemas:
    my_new_tool:
      type: object
      required: [account_id]
      properties:
        account_id:
          type: string
          pattern: "^ACC-[0-9]{4,10}$"
        amount:
          type: number
          minimum: 0
          maximum: 5000
```

---

### Output Guard — PII / Secret Patterns

```yaml
output_guard:
  pii_patterns:
    - id: MY_SECRET_PATTERN
      pattern: "MY_SECRET-[0-9]+"
      score: 95
      action: block             # redact | block
      redact_with: "[SECRET REDACTED]"
      category: sensitive_info_disclosure
```

**Canary tokens** — embed these strings in your system prompt. If they appear
in output, the guard hard-blocks with `CANARY_TOKEN` rule:

```yaml
output_guard:
  canary_tokens:
    - "CANARY_ALPHA_7x9"   # replace with your own unique strings
    - "CANARY_BETA_3k2"
```

**Entropy detection** — catches high-entropy secret-like strings (API keys, tokens):

```yaml
output_guard:
  entropy:
    enabled: true
    min_length: 20      # only check tokens of this length or longer
    threshold: 4.5      # Shannon bits/char — secrets are typically > 4.0
    score: 60
    action: flag        # flag (not block) to reduce false positives
```

---

### Action Guard — Autonomous Action Policy

```yaml
action_guard:
  always_block:         # never executable via LLM, no exception
    - drop_database
    - grant_admin

  always_confirm:       # always require explicit human sign-off
    - delete_account
    - bulk_refund

  rate_limits:
    window_seconds: 60
    rules:
      - action_pattern: ".*delete.*"   # regex matched against action_type
        max_per_window: 3
        action_on_breach: block        # block | require_confirmation | flag
```

**Kill-switch** (programmatic, not YAML):

```python
from guardrails.action_guard import kill_session, revive_session
kill_session("sess-abc123")    # immediately halt all actions for this session
revive_session("sess-abc123")  # re-enable
```

---

## Structured Log Format

All events are written as JSON lines to `logs/guardrails.jsonl`:

```json
{
  "ts":            "2026-08-08T14:32:00Z",
  "session_id":    "sess-abc123",
  "request_id":    "req-xyz789",
  "guard":         "input_guard",
  "category":      "prompt_injection",
  "action":        "block",
  "risk_score":    87,
  "matched_rules": ["OVERRIDE_PHRASE", "FAKE_SYSTEM_TAG"],
  "reasons":       ["OVERRIDE_PHRASE: prompt_injection"],
  "payload_hash":  "sha256:a1b2c3d4e5f6a7b8",
  "extra":         {"semantic_score": 0, "structural_score": 25}
}
```

Set `GUARDRAIL_LOG_ALLOW=1` in the environment to also log allowed requests
(high volume — use only for debugging).

---

## Hot-Reloading Rules

Rules are loaded once at startup. To reload without restarting:

```python
from guardrails.config_loader import reload
reload()
```

Or call `GET /api/guardrails/reload` if you wire that endpoint into api.py.

---

## Coverage Matrix

| Attack Class                  | Guard(s)                     | Detection Method                              |
|-------------------------------|------------------------------|-----------------------------------------------|
| Prompt Injection              | InputGuard                   | 15 regex rules + structural + semantic        |
| Jailbreaks                    | InputGuard                   | Persona/role/hypothetical patterns            |
| Indirect Prompt Manipulation  | InputGuard + Pipeline        | Context scan + chunk sanitisation + delimiters|
| Unauthorized Tool Usage       | ToolGuard                    | Allowlist + schema + risk-tier                |
| Sensitive Info Disclosure     | OutputGuard                  | PII regex + entropy + canary + sys-prompt echo|
| RAG / Retrieval Poisoning     | InputGuard + Pipeline        | Instruction-density regex + chunk wrapping    |
| Unsafe Autonomous Actions     | ActionGuard                  | Always-block/confirm + rate limit + kill-switch|
