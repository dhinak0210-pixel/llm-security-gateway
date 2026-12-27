---
name: gateway-backend
description: Use when building the FastAPI proxy, config, routing, rate limits or logging.
---

1. POST /v1/chat: input checks, call LLM, output checks, return.
2. GET /health. Async httpx with timeouts.
3. Each detector returns {name, score, action: allow|mask|block, reason}.
4. If a detector crashes, block the request (fail closed).
5. SQLite log: time, action, reason, latency, masked text only.
6. Per-client rate limit.
