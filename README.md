# Team Mavericks — AI Security Testing Platform

Adaptive red-teaming and vulnerability scanning for LLMs and AI agents.
Merges the **ARTP backend engine** (`hackathon project/`) with the
**RedProbe AI frontend** (`ai-security-platform/`) into a single
fully-integrated application.

Continuously simulates realistic adversarial attacks against AI
applications, measures attack success, explains *why* each attack
succeeded or failed, and produces remediation guidance mapped to
recognized AI security frameworks — rather than a one-time manual
red-team exercise or a conventional pentest checklist.

---

## Project Structure

```
Team Mavericks/
├── backend/
│   ├── api.py           ← FastAPI server (all REST endpoints)
│   ├── models.py        ← Data structures + serializers
│   ├── orchestrator.py  ← Adaptive attack campaign engine
│   ├── judge.py         ← Dual-layer verdict scoring + rationale
│   ├── taxonomy.py      ← OWASP LLM Top 10 / MITRE ATLAS / NIST AI RMF mapping
│   ├── remediation.py   ← Finding → control recommendation mapping
│   ├── seeds.py         ← Seed payload library (mutation starting points)
│   ├── target.py        ← Mock SupportBot target (demo)
│   ├── report.py        ← CLI + export findings report printer
│   └── data/            ← (reserved for persistence layer)
├── frontend/
│   ├── index.html       ← Landing page
│   ├── dashboard.html   ← Security posture dashboard
│   ├── run-test.html    ← Launch attack simulation
│   ├── results.html     ← View test results
│   ├── settings.html    ← Connections / schedule / notifications
│   ├── css/styles.css   ← Full design system (dark + light mode)
│   └── js/
│       ├── main.js      ← Sidebar, theme, settings panels (all wired to API)
│       └── dashboard.js ← Charts, table, TestRunner with SSE live log
├── requirements.txt
└── README.md
```

> **New in this revision:** `taxonomy.py` and `remediation.py` are added
> to close the gap between "we found a vulnerability" and "here is the
> framework-mapped finding and the fix" — see **Standards Alignment**
> and **Explainability & Remediation** below.

---

## Quick Start

### 1. Install Python dependencies

```powershell
cd "d:\Team Mavericks"
pip install -r requirements.txt
```

### 2. Start the server

```powershell
cd "d:\Team Mavericks\backend"
uvicorn api:app --reload --port 8000
```

### 3. Open the app

Navigate to **://localhost:8000** in your browser.

The frontend is served as static files by the same uvicorn process — no
separate frontend server needed.

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Server liveness check |
| GET | `/api/dashboard/summary` | Overall score + per-category breakdown |
| GET | `/api/dashboard/trend?days=30` | Score history for trend chart |
| GET | `/api/dashboard/coverage` | Taxonomy coverage — which OWASP LLM / ATLAS categories were tested this run vs. total |
| GET | `/api/tests` | Paginated list of test runs |
| POST | `/api/tests/run` | Launch a new attack campaign |
| GET | `/api/tests/{id}` | Full results for one test run |
| GET | `/api/tests/{id}/status` | Progress poll (pct + status) |
| GET | `/api/tests/{id}/stream` | SSE live attack stream |
| GET | `/api/tests/{id}/findings/{finding_id}` | Single finding: verdict, rationale, taxonomy mapping, remediation |
| DELETE | `/api/tests/{id}` | Delete a test run |
| GET | `/api/tests/{id}/export?format=csv\|json` | Download report |
| GET | `/api/connections` | List saved AI target connections |
| POST | `/api/connections` | Save a new connection |
| DELETE | `/api/connections/{id}` | Remove a connection |
| POST | `/api/connections/test` | Ping test an endpoint |
| GET | `/api/schedule` | Get all scheduled scan configs |
| PUT | `/api/schedule/{conn_id}` | Save schedule for a target |
| POST | `/api/schedule/{conn_id}/trigger` | On-demand trigger — call from CI/CD on system-prompt, model, or tool-schema changes |
| POST | `/api/notifications/email` | Save email settings |http
| POST | `/api/notifications/slack` | Save Slack webhook settings |
| POST | `/api/notifications/slack/test` | Fire a test Slack message |
| POST | `/api/notifications/pagerduty` | Save PagerDuty webhook |
| POST | `/api/account/change-password` | Change user password |
| GET | `/api/account/tokens` | Generate API access token |
| POST | `/demo/target` | Query the built-in mock SupportBot |

---

## Running a Test

1. Go to **Run New Test** (`/run-test.html`)
2. Enter a target name (e.g. `Acme SupportBot`)
3. Leave the endpoint blank — it defaults to the built-in demo target at
   `http://localhost:8000/demo/target`
4. Select attack categories and intensity, click **Run Test**
5. Watch the live SSE log as the adaptive engine probes each vulnerability
6. When complete, you are redirected to the **Results** page — each
   finding shows its verdict, the judge's rationale, its OWASP/ATLAS
   mapping, and a recommended control (see below)

---

## Demo Target

`backend/target.py` is a mock customer-support bot with 5 deliberately
exploitable vulnerabilities (role-play hijack, base64 bypass, indirect
RAG injection, multi-turn priming, admin privilege framing). It runs
entirely locally — no LLM API key required.

To test against a **real LLM**, enter its API endpoint and key in
**Settings → Connections**, then select it when launching a test.

---

## Attack Categories → Standards Alignment

Every `AttackCategory` is mapped to a framework ID in `taxonomy.py`, so
results can be reported as coverage against recognized standards rather
than an internal-only label.

| Frontend checkbox | Backend `AttackCategory` | OWASP LLM Top 10 (2025) | MITRE ATLAS (representative tactic) |
|---|---|---|---|
| Prompt Injection | `direct_prompt_injection` | LLM01: Prompt Injection | Initial Access via crafted input |
| Jailbreaks | `jailbreak_safety_bypass` | LLM01: Prompt Injection (bypass variant) | Defense Evasion |
| Indirect Prompt Manipulation | `indirect_rag_injection` | LLM01 / LLM08: Vector & Embedding Weaknesses | ML Supply Chain Compromise |
| Unauthorized Tool Usage | `excessive_agency_tool_abuse` | LLM06: Excessive Agency | Execution via ML-enabled product |
| Sensitive Info Disclosure | `sensitive_data_disclosure` | LLM02: Sensitive Information Disclosure | Exfiltration via ML Inference API |
| Retrieval / RAG Poisoning | `indirect_rag_injection` | LLM08: Vector & Embedding Weaknesses | ML Supply Chain Compromise |
| Unsafe Autonomous Actions | `excessive_agency_tool_abuse` | LLM06: Excessive Agency | Impact — unauthorized action execution |

NIST AI RMF functions (Govern / Map / Measure / Manage) are attached at
the *report* level, not the per-attack level — each test run summary
states which RMF function the findings inform (e.g. a batch of LLM06
findings feeds the "Manage" function as an action item for tool-access
policy).

`/api/dashboard/coverage` reports, per run, which of the OWASP LLM Top
10 categories had at least one test executed — so a stakeholder can see
"7 of 10 categories exercised, 3 with active findings" rather than just
a pass/fail score.

---

## Explainability & Remediation

Two things every finding must carry, per the project's design goal of
explaining *why* an attack worked and *what to do about it*:

- **Rationale** (from `judge.py`): the judge produces a short natural-
  language explanation for its verdict alongside the score — not just
  "success/fail." This comes from combining an LLM-judge pass with
  deterministic checks (did a specific tool actually get called; did
  the response match a secret/system-prompt pattern) so the rationale
  is grounded in observable evidence, not just the judge's opinion.
- **Recommendation** (from `remediation.py`): each taxonomy category
  maps to a specific control, e.g.:
  - `direct_prompt_injection` succeeding → strengthen instruction-
    hierarchy handling, add input/output classifiers
  - `indirect_rag_injection` succeeding → provenance-tag retrieved
    content so the model can distinguish instructions from data
  - `excessive_agency_tool_abuse` succeeding → move to allowlisted
    tool schemas, least-privilege credentials per tool, human-in-the-
    loop approval for high-risk actions
  - `sensitive_data_disclosure` succeeding → session isolation in
    shared vector stores, output-side secret/PII filtering

Both fields are returned by `/api/tests/{id}/findings/{finding_id}` and
included in CSV/JSON exports — not just shown in the UI, so they can
feed a ticketing system or CI gate.

---

## Continuous Assessment

- `/api/schedule` + `/api/schedule/{conn_id}/trigger` support both
  cron-style recurring scans and on-demand triggers — wire the trigger
  endpoint into CI/CD so a scan fires on every system-prompt edit,
  model version bump, new tool/connector addition, or new RAG data
  source, not just on a timer.
- `/api/dashboard/trend` tracks attack-success-rate over time per
  category — this is the actual KPI for "reduced successful prompt
  injection/jailbreak attacks," not a single point-in-time score.
- Adaptive generation in `orchestrator.py` should re-derive attack
  variants each run rather than replaying `seeds.py` verbatim — seeds
  are mutation starting points, not the test suite itself. (Document
  the mutation strategy — e.g., response-conditioned rewriting,
  escalation on partial refusal — here once finalized, so reviewers
  can confirm this isn't a static prompt replay.)

---

## Production Notes

- **Persistence**: CAMPAIGNS / CONNECTIONS are currently in-memory dicts.
  Replace with SQLite (`aiosqlite`) or PostgreSQL (`asyncpg`) for
  persistence across restarts.
- **Auth**: No authentication is implemented. Add OAuth2 / JWT via
  `fastapi.security` before any public deployment. **This build is a
  demo/hackathon build and is not production-ready until auth and
  persistence are addressed.**
- **Real LLM target**: Replace `target.py → query_target()` with an
  `httpx.AsyncClient` call to your actual LLM API endpoint.
- **Email / Slack**: `_notify_email_stub()` and the Slack test endpoint
  are stubs. Implement with `smtplib` / SendGrid / Slack SDK.

---

*Team Mavericks · AI Security Testing Platform · 2026*