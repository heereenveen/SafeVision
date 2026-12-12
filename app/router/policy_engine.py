"""Phase 1 PolicyEngine for PUBLIC, INTERNAL (conservative local), and RESTRICTED routes."""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from app.classifier.base import DetectedEntity
from app.db.repository import PolicyRecord


class RiskLevel(StrEnum):
    """Classification risk level assigned to a request."""

    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    RESTRICTED = "RESTRICTED"


class RouteDecision(StrEnum):
    """Execution route selected by the PolicyEngine."""

    CLOUD_DIRECT = "CLOUD_DIRECT"
    SPLIT_EXECUTION = "SPLIT_EXECUTION"
    LOCAL_ONLY = "LOCAL_ONLY"


class ActionTaken(StrEnum):
    """Audit action recorded per detected entity."""

    MASKED = "MASKED"
    ROUTED_LOCAL = "ROUTED_LOCAL"
    ALLOWED = "ALLOWED"


@dataclass(frozen=True, slots=True)
class EvaluatedEntity:
    """Detected entity paired with the action decided by policy."""

    entity: DetectedEntity
    action_taken: ActionTaken


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Final routing decision for a request."""

    risk_level: RiskLevel
    route: RouteDecision
    is_tainted: bool
    evaluated_entities: list[EvaluatedEntity]


class PolicyEngine:
    """Evaluates Layer 1 entities against active DB policies (Phase 1 scope)."""

    def evaluate(
        self,
        entities: Sequence[DetectedEntity],
        policies: Sequence[PolicyRecord],
        force_local: bool = False,
    ) -> PolicyDecision:
        """Determine RiskLevel, RouteDecision, and taint status from entities and policies."""
        policy_by_type = {p.entity_type: p for p in policies if p.is_active}

        matched_actions: list[tuple[DetectedEntity, str, str]] = []
        for entity in entities:
            policy = policy_by_type.get(entity.entity_type)
            if policy is None:
                continue
            if entity.confidence < policy.min_confidence:
                continue
            matched_actions.append((entity, policy.risk_level, policy.action))

        if force_local:
            evaluated = [
                EvaluatedEntity(
                    entity=entity,
                    action_taken=(
                        ActionTaken.ALLOWED if action == "ALLOW" else ActionTaken.ROUTED_LOCAL
                    ),
                )
                for entity, _, action in matched_actions
            ]
            return PolicyDecision(
                risk_level=RiskLevel.RESTRICTED,
                route=RouteDecision.LOCAL_ONLY,
                is_tainted=True,
                evaluated_entities=evaluated,
            )

        has_local_only = any(action == "LOCAL_ONLY" for _, _, action in matched_actions)
        has_split = any(action == "SPLIT_EXECUTION" for _, _, action in matched_actions)

        if has_local_only:
            evaluated = [
                EvaluatedEntity(
                    entity=entity,
                    action_taken=(
                        ActionTaken.ALLOWED if action == "ALLOW" else ActionTaken.ROUTED_LOCAL
                    ),
                )
                for entity, _, action in matched_actions
            ]
            return PolicyDecision(
                risk_level=RiskLevel.RESTRICTED,
                route=RouteDecision.LOCAL_ONLY,
                is_tainted=True,
                evaluated_entities=evaluated,
            )

        if has_split:
            # Phase 1 has no Vault/pseudonymizer yet: keep risk_level=INTERNAL for analytics,
            # but route LOCAL_ONLY so PII never leaves to cloud in plaintext.
            evaluated = [
                EvaluatedEntity(
                    entity=entity,
                    action_taken=(
                        ActionTaken.ALLOWED if action == "ALLOW" else ActionTaken.ROUTED_LOCAL
                    ),
                )
                for entity, _, action in matched_actions
            ]
            return PolicyDecision(
                risk_level=RiskLevel.INTERNAL,
                route=RouteDecision.LOCAL_ONLY,
                is_tainted=False,
                evaluated_entities=evaluated,
            )

        evaluated = [
            EvaluatedEntity(entity=entity, action_taken=ActionTaken.ALLOWED)
            for entity, _, _ in matched_actions
        ]
        return PolicyDecision(
            risk_level=RiskLevel.PUBLIC,
            route=RouteDecision.CLOUD_DIRECT,
            is_tainted=False,
            evaluated_entities=evaluated,
        )
