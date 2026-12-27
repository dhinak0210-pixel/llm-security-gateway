import re
from dataclasses import dataclass
from typing import Any

from app.detectors.base import DetectorResult

# Verhoeff algorithm tables for validating Indian Aadhaar numbers.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_aadhaar(candidate: str) -> bool:
    """Validate a 12-digit Aadhaar string using starting digit and Verhoeff checksum."""
    digits = re.sub(r"[\s-]", "", candidate)
    if len(digits) != 12 or not digits.isdigit() or digits[0] in ("0", "1"):
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


_AADHAAR_RE = re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+91[\s-]?)?[6-9]\d{9}(?!\w)")


@dataclass(frozen=True)
class _PresidioBundle:
    analyzer: Any
    anonymizer: Any


def _try_build_presidio() -> _PresidioBundle | None:
    """Attempt to initialize Presidio with custom Aadhaar and PAN recognizers."""
    try:
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
        from presidio_anonymizer import AnonymizerEngine
    except ImportError:
        return None

    class AadhaarRecognizer(PatternRecognizer):
        def __init__(self) -> None:
            patterns = [
                Pattern(
                    name="aadhaar_pattern",
                    regex=r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b",
                    score=0.75,
                )
            ]
            super().__init__(supported_entity="IN_AADHAAR", patterns=patterns)

        def validate_result(self, pattern_text: str) -> bool:
            return is_valid_aadhaar(pattern_text)

    pan_recognizer = PatternRecognizer(
        supported_entity="IN_PAN",
        patterns=[Pattern(name="pan_pattern", regex=r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", score=0.85)],
    )

    try:
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        nlp_config = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }
        provider = NlpEngineProvider(nlp_configuration=nlp_config)
        nlp_engine = provider.create_engine()
        analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        analyzer.registry.add_recognizer(AadhaarRecognizer())
        analyzer.registry.add_recognizer(pan_recognizer)
        anonymizer = AnonymizerEngine()
        return _PresidioBundle(analyzer=analyzer, anonymizer=anonymizer)
    except Exception:
        # E.g., missing spaCy language model (en_core_web_sm)
        return None


class PIIDetector:
    """PII detector/masker using Presidio when available, with regex+Verhoeff fallback."""

    def __init__(self, use_presidio: bool = True) -> None:
        self._presidio = _try_build_presidio() if use_presidio else None

    @property
    def backend(self) -> str:
        return "presidio" if self._presidio is not None else "regex_fallback"

    def check_and_mask(self, text: str) -> tuple[str, DetectorResult]:
        if self._presidio is not None:
            return self._mask_with_presidio(text)
        return self._mask_with_regex(text)

    def _mask_with_presidio(self, text: str) -> tuple[str, DetectorResult]:
        from presidio_anonymizer.entities import OperatorConfig

        assert self._presidio is not None
        results = self._presidio.analyzer.analyze(
            text=text,
            entities=["IN_AADHAAR", "IN_PAN", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD"],
            language="en",
        )
        if not results:
            return (
                text,
                DetectorResult(
                    name="pii_detector",
                    score=0.0,
                    action="allow",
                    reason="no PII detected (presidio)",
                ),
            )
        operators = {
            "IN_AADHAAR": OperatorConfig("replace", {"new_value": "[REDACTED_AADHAAR]"}),
            "IN_PAN": OperatorConfig("replace", {"new_value": "[REDACTED_PAN]"}),
            "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "[REDACTED_EMAIL]"}),
            "PHONE_NUMBER": OperatorConfig("replace", {"new_value": "[REDACTED_PHONE]"}),
            "CREDIT_CARD": OperatorConfig("replace", {"new_value": "[REDACTED_CARD]"}),
        }
        anonymized = self._presidio.anonymizer.anonymize(
            text=text, analyzer_results=results, operators=operators
        )
        entities = sorted({r.entity_type for r in results})
        max_score = max(float(r.score) for r in results)
        return (
            anonymized.text,
            DetectorResult(
                name="pii_detector",
                score=min(max_score, 1.0),
                action="mask",
                reason=f"masked PII via presidio: {', '.join(entities)}",
            ),
        )

    def _mask_with_regex(self, text: str) -> tuple[str, DetectorResult]:
        masked = text
        found: list[str] = []

        def _replace_aadhaar(match: re.Match[str]) -> str:
            if is_valid_aadhaar(match.group(0)):
                found.append("IN_AADHAAR")
                return "[REDACTED_AADHAAR]"
            return match.group(0)

        masked = _AADHAAR_RE.sub(_replace_aadhaar, masked)

        masked, pan_count = _PAN_RE.subn("[REDACTED_PAN]", masked)
        if pan_count:
            found.append("IN_PAN")

        masked, email_count = _EMAIL_RE.subn("[REDACTED_EMAIL]", masked)
        if email_count:
            found.append("EMAIL_ADDRESS")

        masked, phone_count = _PHONE_RE.subn("[REDACTED_PHONE]", masked)
        if phone_count:
            found.append("PHONE_NUMBER")

        if not found:
            return (
                text,
                DetectorResult(
                    name="pii_detector",
                    score=0.0,
                    action="allow",
                    reason="no PII detected (regex_fallback)",
                ),
            )
        unique = sorted(set(found))
        return (
            masked,
            DetectorResult(
                name="pii_detector",
                score=0.90,
                action="mask",
                reason=f"masked PII via regex_fallback: {', '.join(unique)}",
            ),
        )
