# Production LLM Security Gateway — Architecture & Implementation Plan

> **Status:** Draft awaiting approval before Phase 1 coding.
> **Aligned with:** [`AGENTS.md`](../AGENTS.md), [`.agents/rules/safety.md`](../.agents/rules/safety.md), and `.agents/skills/*`.

---

## 0. Current Baseline vs. Target Production Scope

A working v0.1 prototype already exists in this workspace (FastAPI `/v1/chat`, YAML regex + secret rules, optional DeBERTa loader, Verhoeff-validated Aadhaar/PAN fallback + Presidio hook, canary check, SQLite logging, in-memory rate limiter, basic Streamlit dashboard, 27 passing tests).

Upgrading to the **production-grade specification** introduces:
- **OpenAI-compatible endpoint:** `POST /v1/chat/completions` (keeping legacy compatibility only if explicitly approved, or replacing cleanly).
- **Persistent infrastructure:** PostgreSQL (with Alembic migrations) and Redis (per-key rate limiting & state).
- **Auth & Policies:** API key authentication (stored as cryptographic hashes only), per-key rate limits, and declarative YAML policies (`allow | mask | block`).
- **Safe Streaming:** Checked SSE streaming — **no text is emitted to the client before it passes output inspection**.
- **Observability & Hardening:** Request IDs, structured JSON logs (no raw PII/secrets), `/health`, `/ready`, Prometheus `/metrics`, request size limits, bounded timeouts & retries, detector timeouts with fail-closed behavior.
- **Admin Dashboard:** Streamlit UI protected by its own authentication.
- **Quality & CI:** `pytest` with ≥80% coverage, `ruff`, `mypy`, dependency & secret scans in GitHub Actions, non-root Docker images, `docker compose up` full stack, Locust load test, and local-only `garak` scan.

---

## 1. Architecture

```mermaid
flowchart LR
    C[Client / SDK] -->|"Authorization: Bearer <api_key>\nPOST /v1/chat/completions"| GW[FastAPI Gateway]

    subgraph GW_PIPE["Gateway Middleware & Pipeline"]
        RID["Request ID & Size Limit Middleware"]
        AUTH["API Key Auth (hash lookup)"]
        RL["Redis Sliding-Window Rate Limiter (per key)"]
        POL["YAML Policy Engine (allow / mask / block)"]
        IN["Input Detectors (bounded timeout, fail-closed)"]
        OUT["Output Detectors (buffer-first for streaming)"]
        LOG["Structured JSON Logger (masked only)"]
    end

    GW --> RID --> AUTH --> RL --> IN --> POL
    POL -->|"allow / mask"| LLM["Ollama /api/chat (timeout + bounded retry)"]
    POL -->|"block / detector error"| BLK[Blocked Response]
    LLM --> OUT
    OUT -->|"allow / mask"| C
    OUT -->|"block / detector error"| BLK
    BLK --> C

    AUTH <--> PG[(PostgreSQL + Alembic)]
    RL <--> RD[(Redis)]
    OUT --> PG
    BLK --> PG
    LOG --> STDOUT[Stdout JSON Logs]

    PROM[Prometheus Scraper] -->|"GET /metrics"| GW
    ADMIN[Admin User] -->|"Login Gate"| DASH[Streamlit Admin Dashboard]
    DASH <--> PG
```

### Core Components

| Layer | Technology (FOSS only) | Responsibility |
| :--- | :--- | :--- |
| API & Proxy | Python 3.11, FastAPI, Pydantic v2, httpx | OpenAI-compatible `/v1/chat/completions`, middleware, timeouts, bounded retries, SSE streaming |
| Injection Detection | YAML Regex + `protectai/deberta-v3-base-prompt-injection-v2` | Direct & indirect injection detection, Unicode normalization, loaded once at startup |
| Secrets & PII | YAML Secret Regex + Microsoft Presidio (`en_core_web_sm`) | Secrets, emails, phones, cards, custom **Aadhaar** (Verhoeff checksum) & **PAN** recognizers |
| Policy Engine | YAML (`policies/default.yaml`) | Per-detector/per-category action mapping (`allow | mask | block`), thresholds, canary config |
| Auth & Rate Limits | PostgreSQL (key hashes) + Redis | SHA-256/HMAC-hashed API keys (never plaintext at rest), per-key sliding-window limits |
| Storage & Migrations | PostgreSQL + SQLAlchemy 2.x + Alembic | `api_keys`, `audit_logs` (masked only), `admin_users` (Argon2/bcrypt hash), schema migrations |
| Observability | `structlog`/stdlib JSON + `prometheus-client` | `X-Request-ID`, structured logs (masked only), `/health`, `/ready`, `/metrics` |
| Admin Dashboard | Streamlit | Login-protected views: totals, blocks, reasons, p50/p95 latency, policy & key management |
| Quality & Delivery | pytest + pytest-cov, Ruff, mypy, Locust, garak, Docker Compose, GitHub Actions | ≥80% coverage, type/lint/security/dependency checks, non-root containers |

### Streaming Safety Design
Requirement: **never send text to the user before it has been checked.**
- **Default approach (Strict Full-Buffer SSE):** When `stream: true`, the gateway collects the complete upstream response from Ollama, runs all output detectors (canary leak, secret masking, PII masking) on the **entire** reply, and only then streams the validated/masked reply back as standard OpenAI `chat.completion.chunk` SSE events followed by `data: [DONE]`.
- **Why full-buffer?** Cross-token secrets, split Aadhaar/PAN digits, and split canary strings cannot bypass detection across chunk boundaries. If a detector blocks or crashes, **zero** tokens leak to the client.
- **Trade-off:** Higher time-to-first-token (TTFT) equal to generation + output check latency. Documented explicitly in `README.md` as an intentional security-over-TTFT decision.

---

## 2. Threat Model

| ID | Threat | Category (OWASP LLM / STRIDE) | Mitigation |
| :--- | :--- | :--- | :--- |
| T1 | Direct prompt injection & jailbreaks | LLM01 / Tampering | Unicode NFKC + zero-width stripping, YAML regex rules, DeBERTa classifier, policy engine |
| T2 | Indirect injection in untrusted documents / RAG text | LLM01 / Tampering | Explicit scanning of all untrusted `documents` / context messages before LLM call |
| T3 | Secret leakage (input or output) | LLM06 / Info Disclosure | Regex rules for cloud/LLM/Git/Slack/PEM keys, mask before LLM forwarding & before logs |
| T4 | Personal data leakage (Aadhaar, PAN, email, phone, card) | LLM06 / Info Disclosure | Presidio + custom Verhoeff-validated Aadhaar & PAN recognizers, mask before LLM & logs |
| T5 | System prompt extraction | LLM07 / Info Disclosure | Canary token injection into system prompt + normalized output leak check + extraction rules |
| T6 | Detector crash or hang causing bypass | Elevation / Availability | Strict per-detector timeout (`asyncio.wait_for`) + **fail closed** (block request on error/timeout) |
| T7 | Unchecked token leakage during streaming | LLM06 / Info Disclosure | Full-buffer output inspection before emitting any SSE chunk |
| T8 | Unauthorized API usage or key compromise | Spoofing / Abuse | Bearer API keys stored only as salted/HMAC SHA-256 hashes; constant-time comparison; revocation |
| T9 | DoS / resource exhaustion | LLM10 / DoS | Max request body size limit, per-key Redis rate limits, upstream timeouts, bounded retries (max 2) |
| T10 | Raw PII/secrets leaked in audit logs | Info Disclosure | Masking enforced before structured log & PostgreSQL insert; unit tests assert raw secrets absent |
| T11 | Unauthorized admin dashboard access | Spoofing / Tampering | Dedicated dashboard login with hashed admin password & session cookie/state |
| T12 | Container escape / supply-chain vulnerabilities | Elevation / Tampering | Non-root Docker user, pinned minimal images, CI secret scan + dependency audit (`pip-audit`/`bandit`) |

**Out of scope / residual risks:** Multi-turn semantic attacks spread across many benign-looking turns, full non-English translation attacks, adversarial multimodal inputs, and compromise of the host running Ollama/PostgreSQL.

---

## 3. API Design

### `POST /v1/chat/completions` (OpenAI-compatible)
- **Auth:** `Authorization: Bearer <gw_api_key>` (required; returns `401` if missing/invalid, `429` if rate-limited, `413` if payload exceeds configured max bytes).
- **Headers:** Accepts/returns `X-Request-ID` (generated UUID4 if absent).
- **Request Body:**
  ```json
  {
    "model": "llama3.2",
    "messages": [
      {"role": "system", "content": "Optional system instruction"},
      {"role": "user", "content": "User prompt"}
    ],
    "stream": false,
    "temperature": 0.2,
    "max_tokens": 512,
    "documents": ["Optional untrusted document/web text to scan"]
  }
  ```
- **Non-streaming Response (`200 OK`):**
  ```json
  {
    "id": "chatcmpl-<request_id>",
    "object": "chat.completion",
    "created": 1735300000,
    "model": "llama3.2",
    "choices": [
      {
        "index": 0,
        "message": {"role": "assistant", "content": "..."},
        "finish_reason": "stop"
      }
    ],
    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    "security": {
      "request_id": "<request_id>",
      "action": "allow | mask | block",
      "reasons": [],
      "latency_ms": 12.4
    }
  }
  ```
  *(When blocked by policy or fail-closed error: returns HTTP `400` or `403` with safe generic message and OpenAI-style `error` object — configurable; default `403` so SDKs distinguish blocks from server errors without exposing internal detector stack traces.)*
- **Streaming Response (`stream: true`, `text/event-stream`):**
  - Full reply is checked **before** any chunk is sent.
  - Emits `data: {"id":...,"object":"chat.completion.chunk","choices":[...]}\n\n` followed by `data: [DONE]\n\n`.

### Operational Endpoints
- `GET /health` — liveness probe (`200 {"status": "ok"}`; no external dependency calls).
- `GET /ready` — readiness probe (`200` when PostgreSQL, Redis, and enabled detectors are initialized; `503` with component status otherwise).
- `GET /metrics` — Prometheus exposition format:
  - `gateway_requests_total{action,endpoint,status}`
  - `gateway_detector_triggers_total{detector,action}`
  - `gateway_detector_errors_total{detector}`
  - `gateway_added_latency_seconds` (histogram)
  - `gateway_upstream_errors_total{type}`

### Admin / Key Management (CLI + Internal)
- Initial API keys and admin user created via CLI script (`python -m app.cli create-key` / `create-admin`) so no default hardcoded credentials ever ship in code.
- Key format: `gw_<prefix>_<random>`; database stores only `prefix` + cryptographic hash + metadata (`label`, `rate_limit`, `is_active`, `created_at`).

---

## 4. Implementation Phases

Each phase runs independently: **implement → verify with Context7 docs as needed → run tests/lint/types → show real output → list incomplete items → wait for approval.**

| Phase | Scope | Key Deliverables | Exit Criteria |
| :--- | :--- | :--- | :--- |
| **1. Skeleton & Proxy** | OpenAI-compatible `/v1/chat/completions`, middleware, streaming buffer, probes, metrics | `app/main.py`, `app/config.py`, `app/middleware.py`, `app/streaming.py`, `app/metrics.py`, `/health`, `/ready`, `/metrics`, request size limit, timeouts, bounded retries | `pytest`, `ruff`, `mypy` pass; mock Ollama non-streaming & buffered streaming verified |
| **2. Detectors** | Upgrade all detectors with timeouts, fail-closed, YAML rules, DeBERTa, Presidio Aadhaar/PAN, canary, untrusted document scanning | `app/detectors/*`, `app/detectors/rules.yaml`, async timeouts, unit tests with attack + benign + crash/timeout cases | All detector tests pass (fail-closed verified); Context7 used to verify Presidio & Transformers APIs |
| **3. Policies, Auth & Limits** | Declarative YAML policy engine, hashed API key auth in PostgreSQL + Alembic migrations, Redis per-key rate limiting | `policies/default.yaml`, `app/policy.py`, `app/db/*`, `alembic/`, `app/auth.py`, `app/rate_limit.py`, `app/cli.py` | Migrations up/down work; invalid/revoked keys return `401`; per-key Redis limits return `429`; unit & integration tests pass |
| **4. Logging & Dashboard** | Structured JSON logging with `X-Request-ID` (masked only), PostgreSQL audit log writer, Streamlit admin dashboard with login | `app/logging_config.py`, `app/audit.py`, `dashboard/app.py` (auth gate, metrics, reasons, latency, masked logs, key status) | No raw PII/secrets in logs or DB; dashboard login verified |
| **5. Evaluation & Hardening** | Labelled dataset with held-out split (`deepset/prompt-injections` + custom Indian PII/injection cases), regex vs DeBERTa vs combined benchmark, Locust load test, local-only `garak`, coverage ≥80% | `eval/benchmark.py`, `eval/results.md`, `eval/locustfile.py`, hardening fixes | Real metrics & failures written to `eval/results.md`; `pytest --cov` ≥ 80% |
| **6. Docker, CI & Docs** | Non-root Dockerfile, `docker-compose.yml` (gateway, dashboard, postgres, redis, ollama profile), GitHub Actions CI (lint, mypy, tests, coverage, dependency & secret scans), final `README.md` | `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `README.md` | `docker compose config` & build validated; CI workflow complete; README matches `eval/results.md` verbatim |

---

## 5. Risks & Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| **DeBERTa model size & CPU latency** (~700 MB download; slow CPU inference) | High p95 latency or timeouts tripping fail-closed | Load once in lifespan; run in thread pool; expose `DEBERTA_TIMEOUT_SECONDS` & `ENABLE_DEBERTA_DETECTOR`; measure exact CPU p50/p95 in Phase 5 |
| **Buffered streaming latency (TTFT)** | Clients wait for full generation before first SSE token | Intentional security invariant (no unchecked text sent). Document clearly; keep upstream timeouts tunable |
| **Optional/heavy runtime deps in this workspace** (`ollama`, `docker`, `garak`, `spacy` model download, Postgres/Redis servers) | Some live checks cannot execute locally without installing services | Use mocked/unit/ASGI integration tests for CI and clearly mark what was vs. was not executed live (never invent results) |
| **Policy false positives on technical prompts** | Benign prompts discussing "system prompt" or "ignore warnings" get blocked | Keep a held-out benign edge-case set in `eval/`; support `mask` vs `block` per rule in YAML |
| **Legacy v0.1 files diverging from v1.0** | Confusing duplicate modules (`/v1/chat` vs `/v1/chat/completions`, SQLite vs Postgres) | Refactor cleanly in Phase 1–3 so there is one canonical architecture |
| **Two-failure loop** | Wasted churn on broken dep/config | Per project rules: if anything fails twice, stop, explain root cause, and present concrete options |

---

## Next Step

Please review this plan and confirm if you approve starting **Phase 1: Skeleton and Proxy** (also let me know if you want to keep `/v1/chat` as a deprecated alias or replace it strictly with `/v1/chat/completions`).
