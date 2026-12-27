from dataclasses import dataclass, field
from pathlib import Path

import yaml

from app.detectors.base import Action


@dataclass(frozen=True)
class DetectorPolicy:
    enabled: bool = True
    action: Action = "block"
    timeout_seconds: float = 2.0
    score_threshold: float = 0.5


@dataclass(frozen=True)
class SecurityPolicy:
    version: int = 1
    default_action: Action = "allow"
    fail_closed: bool = True
    detectors: dict[str, DetectorPolicy] = field(default_factory=dict)

    def for_detector(self, name: str) -> DetectorPolicy:
        return self.detectors.get(name, DetectorPolicy())


def load_policy(path: str | Path = "policies/default.yaml") -> SecurityPolicy:
    policy_path = Path(path)
    if not policy_path.exists():
        return SecurityPolicy()
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    detectors: dict[str, DetectorPolicy] = {}
    for name, cfg in (raw.get("detectors") or {}).items():
        if not isinstance(cfg, dict):
            continue
        action_raw = str(cfg.get("action", "block")).lower()
        action: Action = (
            action_raw if action_raw in ("allow", "mask", "block") else "block"  # type: ignore[assignment]
        )
        detectors[str(name)] = DetectorPolicy(
            enabled=bool(cfg.get("enabled", True)),
            action=action,
            timeout_seconds=float(cfg.get("timeout_seconds", 2.0)),
            score_threshold=float(cfg.get("score_threshold", 0.5)),
        )
    default_raw = str(raw.get("default_action", "allow")).lower()
    default_action: Action = (
        default_raw if default_raw in ("allow", "mask", "block") else "allow"  # type: ignore[assignment]
    )
    return SecurityPolicy(
        version=int(raw.get("version", 1)),
        default_action=default_action,
        fail_closed=bool(raw.get("fail_closed", True)),
        detectors=detectors,
    )
