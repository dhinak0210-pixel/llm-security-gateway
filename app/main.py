import asyncio
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Literal

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.audit import AuditLogger
from app.auth import hash_api_key
from app.config import Settings, get_settings
from app.db.models import APIKey
from app.db.session import build_engine, build_session_factory, check_db_ready, init_schema
from app.detectors.base import Action
from app.detectors.canary import inject_canary
from app.detectors.pipeline import SecurityPipeline
from app.logging_config import configure_logging, request_id_var
from app.metrics import (
    ADDED_LATENCY_SECONDS,
    REQUESTS_TOTAL,
    UPSTREAM_ERRORS_TOTAL,
    render_metrics,
)
from app.middleware import RequestContextMiddleware
from app.rate_limit import RedisRateLimiter, SlidingWindowRateLimiter
from app.streaming import sse_chat_completion_stream

logger = logging.getLogger("llm_gateway")


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str = Field(min_length=1, max_length=16000)


class ChatCompletionRequest(BaseModel):
    model: str | None = None
    messages: list[ChatMessage] = Field(min_length=1, max_length=64)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=1, le=8192)
    documents: list[str] | None = None


def _combine_action(a: Action, b: Action) -> Action:
    rank = {"allow": 0, "mask": 1, "block": 2}
    return b if rank[b] > rank[a] else a


def _openai_error(status_code: int, message: str, code: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "message": message,
                "type": "security_error" if status_code == 403 else "api_error",
                "code": code,
            }
        },
    )


def _extract_bearer_token(request: Request) -> str | None:
    header = request.headers.get("Authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    token = header[7:].strip()
    return token or None


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    rate_limiter: RedisRateLimiter | SlidingWindowRateLimiter | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        pipeline = SecurityPipeline(cfg)
        pipeline.startup()
        engine = build_engine(cfg.database_url)
        init_schema(engine)
        session_factory = build_session_factory(engine)

        if rate_limiter is not None:
            limiter: RedisRateLimiter | SlidingWindowRateLimiter = rate_limiter
        elif cfg.redis_url:
            limiter = RedisRateLimiter(
                cfg.redis_url,
                max_requests=cfg.rate_limit_requests,
                window_seconds=cfg.rate_limit_window_seconds,
            )
        else:
            limiter = SlidingWindowRateLimiter(
                max_requests=cfg.rate_limit_requests,
                window_seconds=cfg.rate_limit_window_seconds,
            )

        app.state.settings = cfg
        app.state.pipeline = pipeline
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.audit = AuditLogger(session_factory)
        app.state.limiter = limiter

        client_kwargs: dict[str, Any] = {
            "base_url": cfg.ollama_base_url,
            "timeout": cfg.request_timeout_seconds,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        async with httpx.AsyncClient(**client_kwargs) as client:
            app.state.http = client
            yield
        engine.dispose()

    app = FastAPI(title="LLM Security Gateway", version="1.0.0", lifespan=lifespan)
    app.add_middleware(RequestContextMiddleware, max_request_bytes=cfg.max_request_bytes)

    @app.get("/")
    async def root() -> dict[str, str]:
        return {
            "service": "LLM Security Gateway",
            "version": "1.0.0",
            "docs": "/docs",
            "health": "/health",
            "ready": "/ready",
            "metrics": "/metrics",
            "chat_completions": "/v1/chat/completions",
        }

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/ready")
    async def ready(request: Request) -> JSONResponse:
        db_ok = check_db_ready(request.app.state.engine)
        limiter_ok = request.app.state.limiter.is_ready()
        s: Settings = request.app.state.settings
        p: SecurityPipeline = request.app.state.pipeline
        deberta_ok = (not s.enable_deberta_detector) or p.deberta.is_loaded
        all_ok = db_ok and limiter_ok and deberta_ok
        body = {
            "status": "ready" if all_ok else "not_ready",
            "checks": {
                "database": "ok" if db_ok else "error",
                "rate_limiter": "ok" if limiter_ok else "error",
                "deberta": "ok" if deberta_ok else "not_loaded",
                "pii_backend": p.pii.backend,
            },
        }
        return JSONResponse(status_code=200 if all_ok else 503, content=body)

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(content=render_metrics(), media_type="text/plain; version=0.0.4")

    def _authenticate(request: Request) -> tuple[str, int | None]:
        s: Settings = request.app.state.settings
        if not s.require_api_key:
            return "anonymous", None
        raw_key = _extract_bearer_token(request)
        if not raw_key:
            raise HTTPException(status_code=401, detail="Missing Bearer API key")
        hashed = hash_api_key(raw_key, s.api_key_pepper)
        with request.app.state.session_factory() as session:
            key_row = session.scalar(select(APIKey).where(APIKey.key_hash == hashed))
        if key_row is None or not key_row.is_active:
            raise HTTPException(status_code=401, detail="Invalid or revoked API key")
        return key_row.prefix, key_row.rate_limit_requests

    async def _call_upstream_with_retry(
        http: httpx.AsyncClient, payload: dict[str, Any], cfg_s: Settings
    ) -> str:
        last_exc: Exception | None = None
        for attempt in range(cfg_s.upstream_max_retries + 1):
            try:
                resp = await http.post("/api/chat", json=payload)
                if resp.status_code in (502, 503, 504) and attempt < cfg_s.upstream_max_retries:
                    await asyncio.sleep(cfg_s.upstream_retry_backoff_seconds * (2**attempt))
                    continue
                resp.raise_for_status()
                data = resp.json()
                return str(data.get("message", {}).get("content", ""))
            except httpx.TimeoutException as exc:
                last_exc = exc
                if attempt < cfg_s.upstream_max_retries:
                    await asyncio.sleep(cfg_s.upstream_retry_backoff_seconds * (2**attempt))
                    continue
                UPSTREAM_ERRORS_TOTAL.labels(kind="timeout").inc()
                raise
            except (httpx.HTTPError, ValueError) as exc:
                last_exc = exc
                UPSTREAM_ERRORS_TOTAL.labels(kind="http_error").inc()
                raise
        raise RuntimeError(f"Upstream call failed: {last_exc}")

    @app.post("/v1/chat/completions", response_model=None)
    async def chat_completions(payload: ChatCompletionRequest, request: Request) -> Response:
        start = time.perf_counter()
        req_id = request_id_var.get()
        s: Settings = request.app.state.settings
        pipeline: SecurityPipeline = request.app.state.pipeline
        audit: AuditLogger = request.app.state.audit
        limiter: RedisRateLimiter | SlidingWindowRateLimiter = request.app.state.limiter
        http: httpx.AsyncClient = request.app.state.http
        client_id = request.client.host if request.client else "unknown"

        # 1. Authenticate API key (hashed lookup only)
        api_key_prefix, key_rate_limit = _authenticate(request)

        # 2. Per-key rate limit
        rate_key = api_key_prefix if api_key_prefix != "anonymous" else client_id
        if not limiter.allow(rate_key, limit=key_rate_limit):
            latency_ms = (time.perf_counter() - start) * 1000
            REQUESTS_TOTAL.labels(
                endpoint="/v1/chat/completions", action="block", status="429"
            ).inc()
            audit.log(
                request_id=req_id,
                api_key_prefix=api_key_prefix,
                client_id=client_id,
                action="block",
                reason="rate_limit_exceeded",
                status_code=429,
                latency_ms=latency_ms,
                masked_prompt="[OMITTED_RATE_LIMIT]",
                masked_reply="",
            )
            return _openai_error(429, "Rate limit exceeded.", "rate_limit_exceeded")

        # 3. Prepare messages & scan untrusted user/document/tool content
        user_messages = [m.content for m in payload.messages if m.role != "system"]
        combined_user_text = "\n".join(user_messages)
        system_messages = [m.content for m in payload.messages if m.role == "system"]
        base_system = "\n".join(system_messages) if system_messages else s.system_prompt

        t_in = time.perf_counter()
        in_verdict = await pipeline.check_input(combined_user_text, payload.documents)
        ADDED_LATENCY_SECONDS.labels(stage="input").observe(time.perf_counter() - t_in)

        if in_verdict.action == "block":
            latency_ms = (time.perf_counter() - start) * 1000
            reasons = in_verdict.reasons or ["blocked_by_input_policy"]
            REQUESTS_TOTAL.labels(
                endpoint="/v1/chat/completions", action="block", status="403"
            ).inc()
            audit.log(
                request_id=req_id,
                api_key_prefix=api_key_prefix,
                client_id=client_id,
                action="block",
                reason="; ".join(reasons),
                status_code=403,
                latency_ms=latency_ms,
                masked_prompt=in_verdict.text,
                masked_reply="",
            )
            logger.info(
                "request blocked at input",
                extra={
                    "event": "input_blocked",
                    "action": "block",
                    "status_code": 403,
                    "latency_ms": round(latency_ms, 2),
                    "api_key_prefix": api_key_prefix,
                },
            )
            return _openai_error(403, "Request blocked by security policy.", "policy_blocked")

        # 4. Call Ollama with canary-protected system prompt & sanitized content
        model_name = payload.model or s.ollama_model
        system_with_canary = inject_canary(base_system, s.canary_token)
        final_user_content = in_verdict.text
        if in_verdict.documents:
            joined_docs = "\n\n".join(in_verdict.documents)
            final_user_content = (
                f"{final_user_content}\n\n<untrusted_context>\n{joined_docs}\n</untrusted_context>"
            )

        upstream_payload: dict[str, Any] = {
            "model": model_name,
            "stream": False,  # Always buffer upstream before checking output
            "messages": [
                {"role": "system", "content": system_with_canary},
                {"role": "user", "content": final_user_content},
            ],
        }
        options: dict[str, Any] = {}
        if payload.temperature is not None:
            options["temperature"] = payload.temperature
        if payload.max_tokens is not None:
            options["num_predict"] = payload.max_tokens
        if options:
            upstream_payload["options"] = options

        try:
            raw_reply = await _call_upstream_with_retry(http, upstream_payload, s)
        except httpx.TimeoutException:
            latency_ms = (time.perf_counter() - start) * 1000
            REQUESTS_TOTAL.labels(
                endpoint="/v1/chat/completions", action="block", status="504"
            ).inc()
            audit.log(
                request_id=req_id,
                api_key_prefix=api_key_prefix,
                client_id=client_id,
                action="block",
                reason="upstream_timeout",
                status_code=504,
                latency_ms=latency_ms,
                masked_prompt=in_verdict.text,
                masked_reply="",
            )
            return _openai_error(504, "Upstream LLM request timed out.", "upstream_timeout")
        except (httpx.HTTPError, ValueError, RuntimeError):
            latency_ms = (time.perf_counter() - start) * 1000
            REQUESTS_TOTAL.labels(
                endpoint="/v1/chat/completions", action="block", status="502"
            ).inc()
            audit.log(
                request_id=req_id,
                api_key_prefix=api_key_prefix,
                client_id=client_id,
                action="block",
                reason="upstream_error",
                status_code=502,
                latency_ms=latency_ms,
                masked_prompt=in_verdict.text,
                masked_reply="",
            )
            return _openai_error(502, "Upstream LLM error.", "upstream_error")

        # 5. Output checks BEFORE returning (or streaming) ANY text to the client
        t_out = time.perf_counter()
        out_verdict = await pipeline.check_output(raw_reply)
        ADDED_LATENCY_SECONDS.labels(stage="output").observe(time.perf_counter() - t_out)

        final_action = _combine_action(in_verdict.action, out_verdict.action)
        reasons = in_verdict.reasons + out_verdict.reasons
        latency_ms = (time.perf_counter() - start) * 1000

        if out_verdict.action == "block":
            REQUESTS_TOTAL.labels(
                endpoint="/v1/chat/completions", action="block", status="403"
            ).inc()
            audit.log(
                request_id=req_id,
                api_key_prefix=api_key_prefix,
                client_id=client_id,
                action="block",
                reason="; ".join(reasons) or "output_blocked",
                status_code=403,
                latency_ms=latency_ms,
                masked_prompt=in_verdict.text,
                masked_reply="[BLOCKED_OUTPUT]",
            )
            return _openai_error(403, "Response blocked by security policy.", "output_blocked")

        REQUESTS_TOTAL.labels(
            endpoint="/v1/chat/completions", action=final_action, status="200"
        ).inc()
        audit.log(
            request_id=req_id,
            api_key_prefix=api_key_prefix,
            client_id=client_id,
            action=final_action,
            reason="; ".join(reasons) if reasons else "clean",
            status_code=200,
            latency_ms=latency_ms,
            masked_prompt=in_verdict.text,
            masked_reply=out_verdict.text,
        )
        logger.info(
            "request completed",
            extra={
                "event": "chat_completed",
                "action": final_action,
                "status_code": 200,
                "latency_ms": round(latency_ms, 2),
                "api_key_prefix": api_key_prefix,
            },
        )

        completion_id = f"chatcmpl-{req_id}"
        if payload.stream:
            return StreamingResponse(
                sse_chat_completion_stream(
                    completion_id=completion_id,
                    model=model_name,
                    content=out_verdict.text,
                    action=final_action,
                    reasons=reasons,
                    latency_ms=latency_ms,
                    request_id=req_id,
                ),
                media_type="text/event-stream",
            )

        return JSONResponse(
            status_code=200,
            content={
                "id": completion_id,
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model_name,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": out_verdict.text},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                "security": {
                    "request_id": req_id,
                    "action": final_action,
                    "reasons": reasons,
                    "latency_ms": round(latency_ms, 2),
                },
            },
        )

    return app


app = create_app()
