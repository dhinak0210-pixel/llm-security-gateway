import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TypeVar

from app.config import Settings
from app.detectors.base import Action, DetectorResult
from app.detectors.canary import check_canary_leak
from app.detectors.deberta_detector import DebertaInjectionDetector
from app.detectors.pii_detector import PIIDetector
from app.detectors.regex_detector import RegexDetector
from app.metrics import DETECTOR_ERRORS_TOTAL, DETECTOR_TRIGGERS_TOTAL
from app.policy import SecurityPolicy, load_policy

T = TypeVar("T")


@dataclass
class PipelineVerdict:
    text: str
    action: Action
    results: list[DetectorResult] = field(default_factory=list)
    documents: list[str] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        return [f"{r.name}: {r.reason}" for r in self.results if r.action != "allow"]


def _combine_action(current: Action, new: Action) -> Action:
    rank = {"allow": 0, "mask": 1, "block": 2}
    return new if rank[new] > rank[current] else current


class SecurityPipeline:
    """Orchestrates input/output detectors with YAML policy, timeouts, and fail-closed."""

    def __init__(self, settings: Settings, policy: SecurityPolicy | None = None) -> None:
        self.settings = settings
        self.policy = policy or load_policy(settings.policy_path)
        self.regex = RegexDetector(settings.rules_path)
        self.pii = PIIDetector(use_presidio=settings.use_presidio_if_available)
        self.deberta = DebertaInjectionDetector(
            model_name=settings.deberta_model_name,
            threshold=settings.deberta_threshold,
            enabled=settings.enable_deberta_detector,
        )

    def startup(self) -> None:
        """Load heavy models once at application startup."""
        if self.settings.enable_deberta_detector:
            self.deberta.load()

    def _effective_fail_closed(self) -> bool:
        return self.settings.fail_closed and self.policy.fail_closed

    def _fail_closed_result(self, name: str, kind: str, detail: str) -> DetectorResult:
        DETECTOR_ERRORS_TOTAL.labels(detector=name, kind=kind).inc()
        action: Action = "block" if self._effective_fail_closed() else "allow"
        return DetectorResult(
            name=name,
            score=1.0 if action == "block" else 0.0,
            action=action,
            reason=f"detector {kind} (fail_closed={self._effective_fail_closed()}): {detail}",
        )

    def _apply_policy(self, res: DetectorResult) -> DetectorResult:
        if res.action == "allow":
            return res
        pol = self.policy.for_detector(res.name)
        if res.score < pol.score_threshold:
            return res.model_copy(
                update={"action": "allow", "reason": f"below policy threshold ({res.score:.2f})"}
            )
        mapped_action: Action = pol.action
        if mapped_action != "allow":
            DETECTOR_TRIGGERS_TOTAL.labels(detector=res.name, action=mapped_action).inc()
        return res.model_copy(update={"action": mapped_action})

    async def _run_sync_with_timeout(
        self, name: str, fn: Callable[[], T]
    ) -> tuple[T | None, DetectorResult | None]:
        timeout = min(
            self.policy.for_detector(name).timeout_seconds,
            self.settings.detector_timeout_seconds,
        )
        try:
            value = await asyncio.wait_for(asyncio.to_thread(fn), timeout=timeout)
            return value, None
        except TimeoutError:
            return None, self._fail_closed_result(name, "timeout", f"exceeded {timeout:.2f}s limit")
        except Exception as exc:
            return None, self._fail_closed_result(name, "error", str(exc))

    async def _run_async_with_timeout(
        self, name: str, coro: Awaitable[T]
    ) -> tuple[T | None, DetectorResult | None]:
        timeout = min(
            self.policy.for_detector(name).timeout_seconds,
            self.settings.detector_timeout_seconds,
        )
        try:
            value: T = await asyncio.wait_for(coro, timeout=timeout)
            return value, None
        except TimeoutError:
            return None, self._fail_closed_result(name, "timeout", f"exceeded {timeout:.2f}s limit")
        except Exception as exc:
            return None, self._fail_closed_result(name, "error", str(exc))

    async def check_input(
        self,
        prompt: str,
        documents: list[str] | None = None,
    ) -> PipelineVerdict:
        results: list[DetectorResult] = []
        action: Action = "allow"
        sanitized_prompt = prompt
        sanitized_docs = list(documents or [])

        items: list[tuple[str, int | None]] = [("prompt", None)]
        items.extend((f"document[{i}]", i) for i in range(len(sanitized_docs)))

        for label, doc_idx in items:
            raw_chunk = sanitized_prompt if doc_idx is None else sanitized_docs[doc_idx]

            # 1. Regex injection detector
            if (
                self.settings.enable_regex_detector
                and self.policy.for_detector("regex_injection").enabled
            ):
                val, err = await self._run_sync_with_timeout(
                    "regex_injection",
                    lambda c=raw_chunk: self.regex.check_injection(c),  # type: ignore[misc]
                )
                res = err if err is not None else self._apply_policy(val)  # type: ignore[arg-type]
                if doc_idx is not None and res.action != "allow":
                    res = res.model_copy(update={"reason": f"[{label}] {res.reason}"})
                results.append(res)
                action = _combine_action(action, res.action)

            # 2. DeBERTa classifier
            if (
                self.settings.enable_deberta_detector
                and self.policy.for_detector("deberta_injection").enabled
            ):
                val, err = await self._run_async_with_timeout(
                    "deberta_injection", self.deberta.classify(raw_chunk)
                )
                res = err if err is not None else self._apply_policy(val)  # type: ignore[arg-type]
                if doc_idx is not None and res.action != "allow":
                    res = res.model_copy(update={"reason": f"[{label}] {res.reason}"})
                results.append(res)
                action = _combine_action(action, res.action)

            # 3. Secret detector / masker
            if (
                self.settings.enable_secret_detector
                and self.policy.for_detector("secret_detector").enabled
            ):
                current = sanitized_prompt if doc_idx is None else sanitized_docs[doc_idx]
                out_pair, err = await self._run_sync_with_timeout(
                    "secret_detector",
                    lambda c=current: self.regex.check_and_mask_secrets(c),  # type: ignore[misc]
                )
                if err is not None:
                    results.append(err)
                    action = _combine_action(action, err.action)
                else:
                    assert out_pair is not None
                    masked, raw_res = out_pair
                    res = self._apply_policy(raw_res)
                    if res.action == "mask":
                        if doc_idx is None:
                            sanitized_prompt = masked
                        else:
                            sanitized_docs[doc_idx] = masked
                    if doc_idx is not None and res.action != "allow":
                        res = res.model_copy(update={"reason": f"[{label}] {res.reason}"})
                    results.append(res)
                    action = _combine_action(action, res.action)

            # 4. PII detector / masker (Presidio or Verhoeff regex fallback)
            if (
                self.settings.enable_pii_detector
                and self.policy.for_detector("pii_detector").enabled
            ):
                current = sanitized_prompt if doc_idx is None else sanitized_docs[doc_idx]
                out_pair, err = await self._run_sync_with_timeout(
                    "pii_detector",
                    lambda c=current: self.pii.check_and_mask(c),  # type: ignore[misc]
                )
                if err is not None:
                    results.append(err)
                    action = _combine_action(action, err.action)
                else:
                    assert out_pair is not None
                    masked, raw_res = out_pair
                    res = self._apply_policy(raw_res)
                    if res.action == "mask":
                        if doc_idx is None:
                            sanitized_prompt = masked
                        else:
                            sanitized_docs[doc_idx] = masked
                    if doc_idx is not None and res.action != "allow":
                        res = res.model_copy(update={"reason": f"[{label}] {res.reason}"})
                    results.append(res)
                    action = _combine_action(action, res.action)

        return PipelineVerdict(
            text=sanitized_prompt, action=action, results=results, documents=sanitized_docs
        )

    async def check_output(self, reply: str) -> PipelineVerdict:
        results: list[DetectorResult] = []
        action: Action = "allow"
        sanitized = reply

        # 1. Canary leak check
        if self.policy.for_detector("canary_detector").enabled:
            val, err = await self._run_sync_with_timeout(
                "canary_detector",
                lambda: check_canary_leak(sanitized, self.settings.canary_token),
            )
            res = err if err is not None else self._apply_policy(val)  # type: ignore[arg-type]
            results.append(res)
            action = _combine_action(action, res.action)

        # 2. Output secret masking
        if (
            self.settings.enable_secret_detector
            and self.policy.for_detector("secret_detector").enabled
        ):
            out_pair, err = await self._run_sync_with_timeout(
                "secret_detector", lambda: self.regex.check_and_mask_secrets(sanitized)
            )
            if err is not None:
                results.append(err)
                action = _combine_action(action, err.action)
            else:
                assert out_pair is not None
                masked, raw_res = out_pair
                res = self._apply_policy(raw_res)
                if res.action == "mask":
                    sanitized = masked
                results.append(res)
                action = _combine_action(action, res.action)

        # 3. Output PII masking
        if self.settings.enable_pii_detector and self.policy.for_detector("pii_detector").enabled:
            out_pair, err = await self._run_sync_with_timeout(
                "pii_detector", lambda: self.pii.check_and_mask(sanitized)
            )
            if err is not None:
                results.append(err)
                action = _combine_action(action, err.action)
            else:
                assert out_pair is not None
                masked, raw_res = out_pair
                res = self._apply_policy(raw_res)
                if res.action == "mask":
                    sanitized = masked
                results.append(res)
                action = _combine_action(action, res.action)

        return PipelineVerdict(text=sanitized, action=action, results=results)
