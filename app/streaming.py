import json
import time
from collections.abc import AsyncIterator

from app.detectors.base import Action


def _chunk_text(text: str, chunk_size: int = 48) -> list[str]:
    if not text:
        return [""]
    return [text[i : i + chunk_size] for i in range(0, len(text), chunk_size)]


async def sse_chat_completion_stream(
    *,
    completion_id: str,
    model: str,
    content: str,
    action: Action,
    reasons: list[str],
    latency_ms: float,
    request_id: str,
    chunk_size: int = 48,
) -> AsyncIterator[str]:
    """Emit already-checked text as OpenAI-compatible SSE chunks.

    Invariant: this generator is called ONLY after the full upstream reply has
    passed every output detector (secrets, PII, canary). Zero unchecked tokens
    are ever streamed to the client.
    """
    created = int(time.time())
    for piece in _chunk_text(content, chunk_size=chunk_size):
        payload = {
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "delta": {"role": "assistant", "content": piece},
                    "finish_reason": None,
                }
            ],
        }
        yield f"data: {json.dumps(payload)}\n\n"

    final_payload = {
        "id": completion_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [
            {
                "index": 0,
                "delta": {},
                "finish_reason": "stop",
            }
        ],
        "security": {
            "request_id": request_id,
            "action": action,
            "reasons": reasons,
            "latency_ms": round(latency_ms, 2),
        },
    }
    yield f"data: {json.dumps(final_payload)}\n\n"
    yield "data: [DONE]\n\n"
