import hashlib
import hmac
import secrets
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

_PASSWORD_HASHER = PasswordHasher()


@dataclass(frozen=True)
class GeneratedAPIKey:
    plaintext: str
    prefix: str
    key_hash: str


def hash_api_key(raw_key: str, pepper: str) -> str:
    """Hash an API key with HMAC-SHA256 using the configured server pepper."""
    return hmac.new(pepper.encode("utf-8"), raw_key.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_api_key_hash(raw_key: str, expected_hash: str, pepper: str) -> bool:
    computed = hash_api_key(raw_key, pepper)
    return hmac.compare_digest(computed, expected_hash)


def generate_api_key(pepper: str) -> GeneratedAPIKey:
    """Generate a new API key; caller displays plaintext once and stores only the hash."""
    prefix = secrets.token_hex(4)
    secret_part = secrets.token_urlsafe(24)
    plaintext = f"gw_{prefix}_{secret_part}"
    return GeneratedAPIKey(
        plaintext=plaintext,
        prefix=prefix,
        key_hash=hash_api_key(plaintext, pepper),
    )


def hash_password(password: str) -> str:
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False
