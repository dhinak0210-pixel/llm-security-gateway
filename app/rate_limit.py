import time
import uuid
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter (for local dev/tests or fallback)."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int | None = None, now: float | None = None) -> bool:
        max_req = self.max_requests if limit is None else limit
        current = time.monotonic() if now is None else now
        cutoff = current - self.window_seconds
        bucket = self._hits[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= max_req:
            return False
        bucket.append(current)
        return True

    def is_ready(self) -> bool:
        return True


class RedisRateLimiter:
    """Redis sorted-set sliding-window rate limiter shared across workers."""

    def __init__(
        self,
        redis_url: str,
        max_requests: int = 60,
        window_seconds: int = 60,
        client: object | None = None,
    ) -> None:
        import redis

        self.redis_url = redis_url
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._client = (
            client
            if client is not None
            else redis.Redis.from_url(redis_url, decode_responses=True, socket_timeout=1.5)
        )

    def allow(self, key: str, limit: int | None = None, now: float | None = None) -> bool:
        max_req = self.max_requests if limit is None else limit
        current = time.time() if now is None else now
        cutoff = current - self.window_seconds
        redis_key = f"gw:ratelimit:{key}"
        member = f"{current}:{uuid.uuid4().hex}"
        pipe = self._client.pipeline()  # type: ignore[attr-defined]
        pipe.zremrangebyscore(redis_key, 0, cutoff)
        pipe.zcard(redis_key)
        pipe.zadd(redis_key, {member: current})
        pipe.expire(redis_key, self.window_seconds + 1)
        results = pipe.execute()
        current_count = int(results[1])
        if current_count >= max_req:
            # Remove the speculative entry we just inserted.
            self._client.zrem(redis_key, member)  # type: ignore[attr-defined]
            return False
        return True

    def is_ready(self) -> bool:
        try:
            return bool(self._client.ping())  # type: ignore[attr-defined]
        except Exception:
            return False
