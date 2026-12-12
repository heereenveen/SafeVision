"""Base classifier types, span conflict resolution, and Layer 1 pipeline."""

import time
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from app.db.repository import PolicyRecord


class DetectorSource(StrEnum):
    """Origin detector that produced a finding."""

    REGEX = "REGEX"
    ENTROPY = "ENTROPY"
    NER = "NER"
    SEMANTIC = "SEMANTIC"


class ClassifierError(Exception):
    """Raised when classification fails unexpectedly (triggers Fail-Closed)."""


@dataclass(frozen=True, slots=True)
class DetectedEntity:
    """Detected sensitive span metadata. Never stores raw secret text."""

    entity_type: str
    start: int
    end: int
    confidence: float
    source: DetectorSource
    rule_name: str | None = None


class TextDetector(Protocol):
    """Protocol implemented by text-level detectors."""

    def detect(self, text: str, policies: Sequence[PolicyRecord] = ()) -> list[DetectedEntity]:
        """Scan text and return detected entity spans."""


_DEFAULT_ACTION_PRIORITY: dict[str, int] = {
    "LOCAL_ONLY": 3,
    "SPLIT_EXECUTION": 2,
    "ALLOW": 1,
}


def resolve_overlapping_spans(
    entities: list[DetectedEntity],
    action_by_type: dict[str, str] | None = None,
) -> list[DetectedEntity]:
    """Resolve overlapping spans by action priority, span length, then confidence."""
    if len(entities) <= 1:
        return sorted(entities, key=lambda e: (e.start, e.end))

    priorities = action_by_type or {}

    def _sort_key(entity: DetectedEntity) -> tuple[int, int, float, int]:
        action = priorities.get(entity.entity_type, "SPLIT_EXECUTION")
        priority = _DEFAULT_ACTION_PRIORITY.get(action, 2)
        span_len = entity.end - entity.start
        return (-priority, -span_len, -entity.confidence, entity.start)

    ordered = sorted(entities, key=_sort_key)
    kept: list[DetectedEntity] = []
    for candidate in ordered:
        overlaps = any(
            candidate.start < existing.end and existing.start < candidate.end for existing in kept
        )
        if not overlaps:
            kept.append(candidate)

    return sorted(kept, key=lambda e: (e.start, e.end))


@dataclass(frozen=True, slots=True)
class Layer1Result:
    """Output of Layer 1 classification across all messages."""

    entities: list[DetectedEntity]
    classification_ms: int


class Layer1Pipeline:
    """Runs deterministic regex/checksum and entropy detectors with span resolution."""

    def __init__(self, detectors: Sequence[TextDetector]) -> None:
        self._detectors = list(detectors)

    def classify_messages(
        self,
        contents: Sequence[str],
        policies: Sequence[PolicyRecord],
    ) -> Layer1Result:
        """Classify message contents and return deduplicated entities plus timing."""
        started = time.perf_counter()
        try:
            action_by_type = {p.entity_type: p.action for p in policies if p.is_active}
            all_entities: list[DetectedEntity] = []
            offset = 0

            for text in contents:
                if text:
                    msg_entities: list[DetectedEntity] = []
                    for detector in self._detectors:
                        msg_entities.extend(detector.detect(text, policies))
                    resolved = resolve_overlapping_spans(msg_entities, action_by_type)
                    for entity in resolved:
                        all_entities.append(
                            DetectedEntity(
                                entity_type=entity.entity_type,
                                start=entity.start + offset,
                                end=entity.end + offset,
                                confidence=entity.confidence,
                                source=entity.source,
                                rule_name=entity.rule_name,
                            )
                        )
                offset += len(text) + 1

            elapsed_ms = max(0, int((time.perf_counter() - started) * 1000))
            return Layer1Result(entities=all_entities, classification_ms=elapsed_ms)
        except ClassifierError:
            raise
        except Exception as exc:
            raise ClassifierError(f"Layer 1 classification failed: {type(exc).__name__}") from exc
