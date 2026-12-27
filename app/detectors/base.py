import re
import unicodedata
from typing import Literal

from pydantic import BaseModel, Field

Action = Literal["allow", "mask", "block"]

# Zero-width and invisible formatting characters commonly used to evade regex rules.
_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_text(text: str) -> str:
    """Normalize Unicode compatibility forms and strip zero-width evasion chars."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = _INVISIBLE_CHARS_RE.sub("", normalized)
    return _WHITESPACE_RE.sub(" ", normalized).strip()


class DetectorResult(BaseModel):
    """Standard result contract returned by every detector."""

    name: str
    score: float = Field(ge=0.0, le=1.0)
    action: Action
    reason: str
