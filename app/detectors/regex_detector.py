import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from app.detectors.base import Action, DetectorResult, normalize_text


@dataclass(frozen=True)
class InjectionRule:
    id: str
    description: str
    pattern: re.Pattern[str]
    score: float
    action: Action


@dataclass(frozen=True)
class SecretRule:
    id: str
    description: str
    pattern: re.Pattern[str]
    replacement: str
    score: float


class RegexDetector:
    """YAML-backed regex detector for prompt injections and secret leakage."""

    def __init__(self, rules_path: str | Path = "app/detectors/rules.yaml") -> None:
        self.rules_path = Path(rules_path)
        self.injection_rules: list[InjectionRule] = []
        self.secret_rules: list[SecretRule] = []
        self._load_rules()

    def _load_rules(self) -> None:
        raw = yaml.safe_load(self.rules_path.read_text(encoding="utf-8")) or {}
        for item in raw.get("injection_rules", []):
            self.injection_rules.append(
                InjectionRule(
                    id=item["id"],
                    description=item.get("description", item["id"]),
                    pattern=re.compile(item["pattern"]),
                    score=float(item.get("score", 0.9)),
                    action=item.get("action", "block"),
                )
            )
        for item in raw.get("secret_rules", []):
            self.secret_rules.append(
                SecretRule(
                    id=item["id"],
                    description=item.get("description", item["id"]),
                    pattern=re.compile(item["pattern"]),
                    replacement=item.get("replacement", "[REDACTED_SECRET]"),
                    score=float(item.get("score", 0.95)),
                )
            )

    def check_injection(self, text: str) -> DetectorResult:
        normalized = normalize_text(text)
        matched: list[InjectionRule] = []
        for rule in self.injection_rules:
            if rule.pattern.search(normalized):
                matched.append(rule)
        if not matched:
            return DetectorResult(
                name="regex_injection",
                score=0.0,
                action="allow",
                reason="no injection pattern matched",
            )
        best = max(matched, key=lambda r: r.score)
        rule_ids = ", ".join(r.id for r in matched)
        return DetectorResult(
            name="regex_injection",
            score=best.score,
            action=best.action,
            reason=f"matched injection rule(s): {rule_ids}",
        )

    def check_and_mask_secrets(self, text: str) -> tuple[str, DetectorResult]:
        masked = text
        matched_ids: list[str] = []
        max_score = 0.0
        for rule in self.secret_rules:
            new_text, count = rule.pattern.subn(rule.replacement, masked)
            if count > 0:
                masked = new_text
                matched_ids.append(rule.id)
                max_score = max(max_score, rule.score)
        if not matched_ids:
            return (
                text,
                DetectorResult(
                    name="secret_detector",
                    score=0.0,
                    action="allow",
                    reason="no secret pattern matched",
                ),
            )
        return (
            masked,
            DetectorResult(
                name="secret_detector",
                score=max_score,
                action="mask",
                reason=f"redacted secret(s): {', '.join(matched_ids)}",
            ),
        )
