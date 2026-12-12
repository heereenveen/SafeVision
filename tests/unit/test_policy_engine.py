"""Unit tests for PolicyEngine and SpanResolver."""

from app.classifier.base import DetectedEntity, DetectorSource, resolve_overlapping_spans
from app.db.database import SYSTEM_POLICIES
from app.db.repository import PolicyRecord
from app.router.policy_engine import PolicyEngine, RiskLevel, RouteDecision


def _system_policies() -> list[PolicyRecord]:
    return [
        PolicyRecord(
            id=idx + 1,
            name=name,
            entity_type=entity_type,
            detector_type="BUILTIN",
            pattern=None,
            min_confidence=0.70,
            risk_level=risk_level,
            action=action,
            is_system=True,
            is_active=True,
            updated_at="2026-01-01T00:00:00+00:00",
        )
        for idx, (name, entity_type, risk_level, action) in enumerate(SYSTEM_POLICIES)
    ]


def test_policy_engine_routes_public_internal_and_restricted() -> None:
    engine = PolicyEngine()
    policies = _system_policies()

    pub = engine.evaluate([], policies, force_local=False)
    assert pub.risk_level == RiskLevel.PUBLIC
    assert pub.route == RouteDecision.CLOUD_DIRECT
    assert pub.is_tainted is False

    paranoid = engine.evaluate([], policies, force_local=True)
    assert paranoid.risk_level == RiskLevel.RESTRICTED
    assert paranoid.route == RouteDecision.LOCAL_ONLY
    assert paranoid.is_tainted is True

    internal = engine.evaluate(
        [DetectedEntity("EMAIL", 0, 15, 1.0, DetectorSource.REGEX)],
        policies,
    )
    assert internal.risk_level == RiskLevel.INTERNAL
    assert internal.route == RouteDecision.LOCAL_ONLY
    assert internal.is_tainted is False

    restricted = engine.evaluate(
        [DetectedEntity("API_KEY", 0, 28, 1.0, DetectorSource.REGEX)],
        policies,
    )
    assert restricted.risk_level == RiskLevel.RESTRICTED
    assert restricted.route == RouteDecision.LOCAL_ONLY
    assert restricted.is_tainted is True


def test_span_resolver_prefers_higher_priority_and_longer_span() -> None:
    action_by_type = {p.entity_type: p.action for p in _system_policies()}
    entities = [
        DetectedEntity("HIGH_ENTROPY_SECRET", 10, 40, 0.85, DetectorSource.ENTROPY),
        DetectedEntity("API_KEY", 10, 45, 1.0, DetectorSource.REGEX),
        DetectedEntity("EMAIL", 5, 25, 1.0, DetectorSource.REGEX),
    ]
    resolved = resolve_overlapping_spans(entities, action_by_type)
    assert len(resolved) == 1
    assert resolved[0].entity_type == "API_KEY"
