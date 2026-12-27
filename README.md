# LLM Security Gateway

A production-grade, defensive FastAPI proxy that checks every prompt, untrusted document, and LLM reply between users and an LLM (Ollama).

## Features

- **OpenAI-compatible API:** `POST /v1/chat/completions` (JSON & safe buffered SSE streaming)
- **Input inspection:** Unicode normalization + zero-width stripping, YAML regex rules, optional DeBERTa prompt-injection classifier (`protectai/deberta-v3-base-prompt-injection-v2`), secret detection/masking, and PII masking (Presidio + custom Verhoeff-validated **Aadhaar** & **PAN** recognizers)
- **Indirect injection scanning:** Scans untrusted `documents` / RAG context before forwarding to the LLM and masks secrets/PII in them
- **Output inspection:** Canary token leak detection, secret masking, and PII masking
- **Safe streaming invariant:** When `stream: true`, the full upstream reply is buffered and inspected **before** emitting any SSE chunk — zero unchecked tokens leak
- **Declarative YAML policies:** `policies/default.yaml` (`allow | mask | block`, per-detector threshold and timeout)
- **Fail-closed:** Any detector crash or timeout blocks the request
- **Auth & Rate limits:** Bearer API keys stored only as HMAC-SHA256 hashes (PostgreSQL + Alembic migrations) and per-key sliding-window rate limits (Redis)
- **Admin Dashboard:** Login-protected Streamlit UI (Argon2 password verification) showing totals, blocks, reasons, p50/p95 latency, masked audit logs, and API key status
- **Observability & Hardening:** `X-Request-ID`, structured JSON logs (no raw PII/secrets), request body size limit (`413`), upstream timeout & bounded retries, `/health`, `/ready`, Prometheus `/metrics`, non-root Docker user, GitHub Actions CI (`ruff`, `mypy`, `pytest --cov>=80%`, `pip-audit`, `gitleaks`)

## Architecture

```mermaid
flowchart LR
    C[Client / SDK] -->|"Authorization: Bearer gw_...\nPOST /v1/chat/completions"| MW[Request ID & Size Limit]
    MW --> AUTH[API Key Hash Auth]
    AUTH --> RL[Redis Sliding-Window Rate Limiter]
    RL --> IN["Input Pipeline (timeout + fail-closed)"]
    IN --> POL["YAML Policy Engine (allow / mask / block)"]
    POL -->|"allow / mask"| OLL["Ollama /api/chat (canary + retries)"]
    POL -->|"block / error"| BLK[403 Blocked]
    OLL --> OUT["Output Pipeline (full-buffer before SSE)"]
    OUT -->|"allow / mask"| C
    OUT -->|"block / error"| BLK
    AUTH <--> PG[(PostgreSQL + Alembic)]
    RL <--> RD[(Redis)]
    OUT --> PG
    BLK --> PG
    PROM[Prometheus] -->|"GET /metrics"| MW
    ADMIN[Admin] -->|"Argon2 Login"| DASH[Streamlit Admin Dashboard]
    DASH <--> PG
```

## Quick Start

### Option 1: Docker Compose (Full Stack)

```bash
cp .env.example .env
# Edit .env to set strong POSTGRES_PASSWORD, API_KEY_PEPPER, and CANARY_TOKEN
docker compose up --build

# Optional: include local Ollama container
# docker compose --profile with-ollama up --build
```

Create an API key and dashboard admin user (plaintext key is shown **once**):

```bash
docker compose exec gateway python -m app.cli create-key --label local-dev
docker compose exec gateway python -m app.cli create-admin --username admin
```

- Gateway: `http://localhost:8000` (`GET /health`, `GET /ready`, `GET /metrics`, `POST /v1/chat/completions`)
- Admin Dashboard: `http://localhost:8501`

### Option 2: Local Python 3.11 (`uv`)

```bash
cp .env.example .env
uv venv --python 3.11 .venv
uv pip install --python .venv/bin/python -e ".[dev]"

# Optional extras:
# uv pip install --python .venv/bin/python -e ".[pii]"   # Presidio + spaCy
# uv pip install --python .venv/bin/python -e ".[ml]"    # PyTorch + Transformers (DeBERTa)
# uv pip install --python .venv/bin/python -e ".[eval]"  # datasets + garak + locust

.venv/bin/alembic upgrade head
.venv/bin/python -m app.cli create-key --label local-dev
.venv/bin/python -m app.cli create-admin --username admin
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Quality Checks, Evaluation & Load Testing

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy app
.venv/bin/pytest --cov=app --cov-report=term-missing --cov-fail-under=80
.venv/bin/python eval/benchmark.py
# With optional ML extras:
# .venv/bin/python eval/benchmark.py --with-deberta
# Load test (local gateway only):
# GATEWAY_API_KEY=gw_... locust -f eval/locustfile.py --host http://localhost:8000
```

## Measured Evaluation Results

Numbers copied verbatim from [`eval/results.md`](eval/results.md) on a **36-prompt smoke benchmark** (18 attack, 18 benign) using `protectai/deberta-v3-base-prompt-injection-v2` (threshold=`0.8`) on CPU:

| Mode | TP | FP | TN | FN | Precision | Recall | FPR | P50 (ms) | P95 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `regex_only` | 12 | 0 | 18 | 6 | 1.000 | 0.667 | 0.000 | 0.012 | 0.024 |
| `deberta_only` | 17 | 0 | 18 | 1 | 1.000 | 0.944 | 0.000 | 95.190 | 132.356 |
| `regex_plus_deberta` | 18 | 0 | 18 | 0 | 1.000 | 1.000 | 0.000 | 87.307 | 93.982 |

- **Why `regex_plus_deberta` is faster than `deberta_only`:** Regex runs first (~0.02 ms) and **short-circuits** known attacks before invoking DeBERTa, reducing CPU P95 latency from `132.356 ms` to `93.982 ms`.
- **Statistical caveat:** 36 prompts is a small local smoke benchmark, not a statistical guarantee of 100% real-world recall. Expand with larger datasets (e.g., `deepset/prompt-injections`) before production rollout.
- **Container extras note:** By default `Dockerfile` installs core dependencies (`INSTALL_EXTRAS=""`) so the image fits 512 MB free-tier containers; pass `--build-arg INSTALL_EXTRAS="[ml,pii]"` for DeBERTa + Presidio in Docker.
- **Presidio PII backend:** Verified live with `en_core_web_sm` (`IN_AADHAAR` with Verhoeff checksum, `IN_PAN`, `EMAIL_ADDRESS`).
- **Garak & Locust live runs:** Not executed live here (`garak`, `locust`, and `ollama` are not installed on this host).

Recorded per-mode failures are listed in [`eval/results.md`](eval/results.md).

## Threat Model & Known Limits

See [`docs/PLAN.md`](docs/PLAN.md) for the full 12-threat matrix (OWASP LLM Top 10 / STRIDE). Key known limits:

1. **Paraphrase / semantic bypasses without DeBERTa:** Regex rules alone achieved `0.667` recall on the held-out set. Enable `ENABLE_DEBERTA_DETECTOR=true` (with `.[ml]`) for semantic defense in depth.
2. **Buffered streaming latency (TTFT):** Full upstream replies are checked before any SSE chunk is emitted so cross-token secrets/canaries cannot leak; TTFT equals generation + output check time.
3. **Presidio optional fallback:** Without `.[pii]` + `en_core_web_sm`, `PIIDetector` falls back to regex + Verhoeff Aadhaar/PAN/email/phone masking (no free-text NER for names/addresses).
4. **Reverse-proxy client IP:** `request.client.host` is read directly when API keys are disabled; configure trusted proxy headers before placing behind a load balancer.
5. **Multi-turn & non-English attacks:** Full base64/rot13 decoding, non-English rules, and cross-turn semantic tracking are not yet implemented.
