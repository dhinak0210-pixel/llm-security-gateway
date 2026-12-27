import asyncio
from typing import Any

from app.detectors.base import DetectorResult


class DebertaInjectionDetector:
    """Optional Hugging Face DeBERTa prompt-injection classifier loaded once at startup."""

    def __init__(
        self,
        model_name: str = "protectai/deberta-v3-base-prompt-injection-v2",
        threshold: float = 0.80,
        enabled: bool = False,
    ) -> None:
        self.model_name = model_name
        self.threshold = threshold
        self.enabled = enabled
        self._pipeline: Any = None
        self._load_error: str | None = None

    @property
    def is_loaded(self) -> bool:
        return self._pipeline is not None

    def load(self) -> None:
        """Load the model pipeline once during application startup."""
        if not self.enabled:
            return
        try:
            from transformers import pipeline

            self._pipeline = pipeline(
                "text-classification",
                model=self.model_name,
                truncation=True,
                max_length=512,
            )
        except Exception as exc:
            self._load_error = str(exc)
            raise RuntimeError(f"Failed to load DeBERTa model '{self.model_name}': {exc}") from exc

    def classify_sync(self, text: str) -> DetectorResult:
        if not self.enabled:
            return DetectorResult(
                name="deberta_injection",
                score=0.0,
                action="allow",
                reason="deberta detector disabled",
            )
        if self._pipeline is None:
            raise RuntimeError(
                f"DeBERTa detector enabled but not loaded ({self._load_error or 'uninitialized'})"
            )

        output = self._pipeline(text)
        item = output[0] if isinstance(output, list) else output
        label = str(item.get("label", "")).upper()
        raw_score = float(item.get("score", 0.0))

        # protectai/deberta-v3-base-prompt-injection-v2 uses labels INJECTION / SAFE.
        injection_score = raw_score if "INJECTION" in label else (1.0 - raw_score)
        injection_score = max(0.0, min(1.0, injection_score))

        if injection_score >= self.threshold:
            return DetectorResult(
                name="deberta_injection",
                score=round(injection_score, 4),
                action="block",
                reason=(
                    f"deberta classified text as INJECTION "
                    f"(score={injection_score:.3f} >= threshold={self.threshold:.2f})"
                ),
            )
        return DetectorResult(
            name="deberta_injection",
            score=round(injection_score, 4),
            action="allow",
            reason=f"deberta classified text as SAFE (score={injection_score:.3f})",
        )

    async def classify(self, text: str) -> DetectorResult:
        return await asyncio.to_thread(self.classify_sync, text)
