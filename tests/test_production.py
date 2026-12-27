import json
import logging
from pathlib import Path
from unittest.mock import MagicMock

from app.auth import generate_api_key, hash_password, verify_api_key_hash, verify_password
from app.logging_config import JsonLogFormatter, request_id_var
from app.policy import load_policy
from app.rate_limit import RedisRateLimiter, SlidingWindowRateLimiter


def test_api_key_hashing_and_argon2_password() -> None:
    pepper = "server-pepper"
    gen = generate_api_key(pepper)
    assert gen.plaintext.startswith(f"gw_{gen.prefix}_")
    assert verify_api_key_hash(gen.plaintext, gen.key_hash, pepper) is True
    assert verify_api_key_hash("gw_wrong_key", gen.key_hash, pepper) is False

    pw_hash = hash_password("StrongAdminPass!99")
    assert verify_password("StrongAdminPass!99", pw_hash) is True
    assert verify_password("wrong-pass", pw_hash) is False


def test_policy_loader(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        """
version: 2
default_action: allow
fail_closed: true
detectors:
  regex_injection:
    enabled: true
    action: mask
    timeout_seconds: 0.75
    score_threshold: 0.7
""",
        encoding="utf-8",
    )
    policy = load_policy(policy_file)
    assert policy.version == 2
    assert policy.fail_closed is True
    det = policy.for_detector("regex_injection")
    assert det.action == "mask"
    assert det.timeout_seconds == 0.75
    assert det.score_threshold == 0.7


def test_sliding_window_and_mocked_redis_rate_limiter() -> None:
    mem = SlidingWindowRateLimiter(max_requests=2, window_seconds=10)
    assert mem.allow("k1", now=1.0) is True
    assert mem.allow("k1", now=2.0) is True
    assert mem.allow("k1", now=3.0) is False
    assert mem.allow("k1", now=12.0) is True
    assert mem.is_ready() is True

    fake_pipe = MagicMock()
    fake_pipe.execute.return_value = [0, 0, 1, True]
    fake_redis = MagicMock()
    fake_redis.pipeline.return_value = fake_pipe
    fake_redis.ping.return_value = True

    rl = RedisRateLimiter(
        "redis://mock:6379/0", max_requests=1, window_seconds=60, client=fake_redis
    )
    assert rl.allow("k1", now=100.0) is True
    assert rl.is_ready() is True

    fake_pipe.execute.return_value = [0, 1, 1, True]
    assert rl.allow("k1", now=101.0) is False
    fake_redis.zrem.assert_called_once()


def test_json_log_formatter_includes_request_id() -> None:
    formatter = JsonLogFormatter()
    token = request_id_var.set("req-123")
    try:
        record = logging.LogRecord(
            name="llm_gateway",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="hello",
            args=(),
            exc_info=None,
        )
        record.action = "allow"
        parsed = json.loads(formatter.format(record))
        assert parsed["request_id"] == "req-123"
        assert parsed["action"] == "allow"
        assert parsed["message"] == "hello"
    finally:
        request_id_var.reset(token)
