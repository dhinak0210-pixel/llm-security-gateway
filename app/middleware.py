import uuid
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.logging_config import request_id_var


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Assigns X-Request-ID and enforces max request body size."""

    def __init__(self, app, max_request_bytes: int = 1_048_576) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self.max_request_bytes = max_request_bytes

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        token = request_id_var.set(req_id)
        try:
            content_length = request.headers.get("content-length")
            if content_length is not None:
                try:
                    if int(content_length) > self.max_request_bytes:
                        return JSONResponse(
                            status_code=413,
                            content={
                                "error": {
                                    "message": "Request body exceeds maximum allowed size.",
                                    "type": "invalid_request_error",
                                    "code": "payload_too_large",
                                }
                            },
                            headers={"X-Request-ID": req_id},
                        )
                except ValueError:
                    return JSONResponse(
                        status_code=400,
                        content={"error": {"message": "Invalid Content-Length header."}},
                        headers={"X-Request-ID": req_id},
                    )

            response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            return response
        finally:
            request_id_var.reset(token)
