"""Execution orchestrator implementing Fail-Closed routing, fallback, and audit logging."""

import logging
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from app.api.schemas import (
    ChatCompletionRequest,
    ChatCompletionResponse,
    Choice,
    ChoiceMessage,
    DetectionMetadata,
    PrivacyMetadata,
    UsageInfo,
)
from app.classifier.base import ClassifierError, Layer1Pipeline
from app.core.config import Settings
from app.db.repository import DetectionLogCreate, Repository, RequestLogCreate
from app.providers.base import BaseLLMProvider, LLMMessage, ProviderError, ProviderHTTPError
from app.router.policy_engine import PolicyDecision, PolicyEngine, RiskLevel, RouteDecision

logger = logging.getLogger(__name__)


class PrivacyBlockError(Exception):
    """Raised when a local-only request cannot be served by vLLM (Fail-Closed HTTP 503)."""

    def __init__(self, request_id: str, message: str, headers: dict[str, str]) -> None:
        self.request_id = request_id
        self.message = message
        self.headers = headers
        super().__init__(message)


class CloudUpstreamError(Exception):
    """Raised when cloud inference fails and fallback is disabled or also unavailable."""

    def __init__(
        self,
        request_id: str,
        code: str,
        message: str,
        headers: dict[str, str],
    ) -> None:
        self.request_id = request_id
        self.code = code
        self.message = message
        self.headers = headers
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class OrchestrationResult:
    """Completed chat response paired with mandatory X-* HTTP headers."""

    response: ChatCompletionResponse
    headers: dict[str, str]


class ExecutionOrchestrator:
    """Coordinates Layer 1 classification, policy evaluation, LLM execution, and audit logs."""

    def __init__(
        self,
        pipeline: Layer1Pipeline,
        policy_engine: PolicyEngine,
        vllm_provider: BaseLLMProvider,
        cloud_provider: BaseLLMProvider,
        repository: Repository,
        settings: Settings,
    ) -> None:
        self._pipeline = pipeline
        self._policy_engine = policy_engine
        self._vllm = vllm_provider
        self._cloud = cloud_provider
        self._repo = repository
        self._settings = settings

    async def handle_chat_completion(
        self,
        request: ChatCompletionRequest,
        request_id: str,
    ) -> OrchestrationResult:
        """Classify, route, execute, and log a non-streaming chat completion request."""
        session_id = request.privacy_options.session_id or str(uuid.uuid4())
        await self._repo.get_or_create_session(
            session_id=session_id,
            history_policy=request.privacy_options.history_policy,
        )
        policies = await self._repo.get_active_policies()

        contents = [msg.content for msg in request.messages]
        classification_started = time.perf_counter()
        classifier_failed = False

        try:
            layer1 = self._pipeline.classify_messages(contents, policies)
            classification_ms = layer1.classification_ms
            decision = self._policy_engine.evaluate(
                entities=layer1.entities,
                policies=policies,
                force_local=request.privacy_options.force_local,
            )
        except ClassifierError as exc:
            classifier_failed = True
            classification_ms = max(0, int((time.perf_counter() - classification_started) * 1000))
            logger.error(
                "Classifier failure triggered Fail-Closed LOCAL_ONLY",
                extra={"request_id": request_id, "error_code": type(exc).__name__},
            )
            decision = PolicyDecision(
                risk_level=RiskLevel.RESTRICTED,
                route=RouteDecision.LOCAL_ONLY,
                is_tainted=True,
                evaluated_entities=[],
            )

        updated_session = await self._repo.update_session_state(
            session_id=session_id,
            is_tainted=decision.is_tainted,
            risk_level=decision.risk_level.value,
        )

        llm_messages = [LLMMessage(role=m.role, content=m.content) for m in request.messages]
        resolved_cloud_model = (
            self._settings.cloud_model
            if request.model == "privacy-router-auto"
            else request.model
        )
        resolved_vllm_model = self._settings.vllm_model

        fallback_used = False
        provider_used = "vllm"
        model_used = resolved_vllm_model
        inference_started = time.perf_counter()

        if decision.route == RouteDecision.LOCAL_ONLY:
            try:
                llm_response = await self._vllm.generate(
                    messages=llm_messages,
                    model=resolved_vllm_model,
                    temperature=request.temperature,
                    max_tokens=request.max_tokens,
                )
            except ProviderError as exc:
                inference_ms = max(0, int((time.perf_counter() - inference_started) * 1000))
                headers = self._build_headers(
                    request_id=request_id,
                    decision=decision,
                    session_tainted=updated_session.is_tainted,
                    fallback_used=False,
                    classification_ms=classification_ms,
                )
                await self._write_audit_logs(
                    request_id=request_id,
                    session_id=session_id,
                    decision=decision,
                    provider_used="vllm",
                    model_used=resolved_vllm_model,
                    fallback_used=False,
                    classification_ms=classification_ms,
                    inference_ms=inference_ms,
                    prompt_tokens=0,
                    completion_tokens=0,
                    status_code=503,
                    error_code="PRIVACY_BLOCK_LOCAL_UNAVAILABLE",
                )
                logger.warning(
                    "Fail-Closed privacy block: local vLLM unavailable",
                    extra={
                        "request_id": request_id,
                        "session_id": session_id,
                        "route": decision.route.value,
                        "risk_level": decision.risk_level.value,
                        "status_code": 503,
                        "error_code": "PRIVACY_BLOCK_LOCAL_UNAVAILABLE",
                    },
                )
                raise PrivacyBlockError(
                    request_id=request_id,
                    message=(
                        "Request classified as RESTRICTED cannot be routed to cloud providers "
                        "and local vLLM is unavailable."
                    ),
                    headers=headers,
                ) from exc
        else:
            # CLOUD_DIRECT
            try:
                provider_used = self._settings.cloud_provider
                model_used = resolved_cloud_model
                llm_response = await self._cloud.generate(
                    messages=llm_messages,
                    model=resolved_cloud_model,
                    temperature=request.temperature,
                    max_tokens=request.max_tokens,
                )
            except ProviderError as cloud_exc:
                should_fallback = self._settings.allow_cloud_to_local_fallback and not isinstance(
                    cloud_exc, ProviderHTTPError
                )
                if not should_fallback:
                    inference_ms = max(0, int((time.perf_counter() - inference_started) * 1000))
                    headers = self._build_headers(
                        request_id=request_id,
                        decision=decision,
                        session_tainted=updated_session.is_tainted,
                        fallback_used=False,
                        classification_ms=classification_ms,
                    )
                    await self._write_audit_logs(
                        request_id=request_id,
                        session_id=session_id,
                        decision=decision,
                        provider_used=self._settings.cloud_provider,
                        model_used=resolved_cloud_model,
                        fallback_used=False,
                        classification_ms=classification_ms,
                        inference_ms=inference_ms,
                        prompt_tokens=0,
                        completion_tokens=0,
                        status_code=502,
                        error_code="CLOUD_PROVIDER_UNAVAILABLE",
                    )
                    raise CloudUpstreamError(
                        request_id=request_id,
                        code="CLOUD_PROVIDER_UNAVAILABLE",
                        message="Cloud provider request failed and fallback is disabled.",
                        headers=headers,
                    ) from cloud_exc

                try:
                    fallback_used = True
                    provider_used = "vllm"
                    model_used = resolved_vllm_model
                    llm_response = await self._vllm.generate(
                        messages=llm_messages,
                        model=resolved_vllm_model,
                        temperature=request.temperature,
                        max_tokens=request.max_tokens,
                    )
                except ProviderError as local_exc:
                    inference_ms = max(0, int((time.perf_counter() - inference_started) * 1000))
                    headers = self._build_headers(
                        request_id=request_id,
                        decision=decision,
                        session_tainted=updated_session.is_tainted,
                        fallback_used=True,
                        classification_ms=classification_ms,
                    )
                    await self._write_audit_logs(
                        request_id=request_id,
                        session_id=session_id,
                        decision=decision,
                        provider_used="vllm",
                        model_used=resolved_vllm_model,
                        fallback_used=True,
                        classification_ms=classification_ms,
                        inference_ms=inference_ms,
                        prompt_tokens=0,
                        completion_tokens=0,
                        status_code=502,
                        error_code="ALL_PROVIDERS_UNAVAILABLE",
                    )
                    raise CloudUpstreamError(
                        request_id=request_id,
                        code="ALL_PROVIDERS_UNAVAILABLE",
                        message="Cloud provider and local vLLM fallback are both unavailable.",
                        headers=headers,
                    ) from local_exc

        inference_ms = max(0, int((time.perf_counter() - inference_started) * 1000))
        await self._write_audit_logs(
            request_id=request_id,
            session_id=session_id,
            decision=decision,
            provider_used=provider_used,
            model_used=model_used,
            fallback_used=fallback_used,
            classification_ms=classification_ms,
            inference_ms=inference_ms,
            prompt_tokens=llm_response.usage.prompt_tokens,
            completion_tokens=llm_response.usage.completion_tokens,
            status_code=200,
            error_code="CLASSIFIER_FAIL_CLOSED" if classifier_failed else None,
        )

        headers = self._build_headers(
            request_id=request_id,
            decision=decision,
            session_tainted=updated_session.is_tainted,
            fallback_used=fallback_used,
            classification_ms=classification_ms,
        )

        privacy_metadata: PrivacyMetadata | None = None
        if request.privacy_options.return_inspection:
            privacy_metadata = PrivacyMetadata(
                route_taken=decision.route.value,
                risk_level=decision.risk_level.value,
                sanitized_prompt=None,
                detections=[
                    DetectionMetadata(
                        entity_type=ev.entity.entity_type,
                        source=ev.entity.source.value,
                        confidence=ev.entity.confidence,
                        action=ev.action_taken.value,
                    )
                    for ev in decision.evaluated_entities
                ],
                unmapped_placeholders_count=0,
                classification_ms=classification_ms,
                inference_ms=inference_ms,
            )

        response = ChatCompletionResponse(
            id=llm_response.id,
            model=llm_response.model,
            choices=[
                Choice(
                    index=0,
                    message=ChoiceMessage(role="assistant", content=llm_response.content),
                    finish_reason=llm_response.finish_reason,
                )
            ],
            usage=UsageInfo(
                prompt_tokens=llm_response.usage.prompt_tokens,
                completion_tokens=llm_response.usage.completion_tokens,
                total_tokens=llm_response.usage.total_tokens,
            ),
            privacy_metadata=privacy_metadata,
        )

        logger.info(
            "Chat completion processed",
            extra={
                "request_id": request_id,
                "session_id": session_id,
                "route": decision.route.value,
                "risk_level": decision.risk_level.value,
                "entities_detected": len(decision.evaluated_entities),
                "classification_ms": classification_ms,
                "inference_ms": inference_ms,
                "fallback_used": fallback_used,
                "status_code": 200,
            },
        )
        return OrchestrationResult(response=response, headers=headers)

    def _estimate_cloud_usd(self, prompt_tokens: int, completion_tokens: int) -> float:
        input_cost = (prompt_tokens / 1_000_000) * self._settings.cloud_input_cost_per_1m
        output_cost = (completion_tokens / 1_000_000) * self._settings.cloud_output_cost_per_1m
        return round(input_cost + output_cost, 8)

    async def _write_audit_logs(
        self,
        *,
        request_id: str,
        session_id: str,
        decision: PolicyDecision,
        provider_used: str,
        model_used: str,
        fallback_used: bool,
        classification_ms: int,
        inference_ms: int,
        prompt_tokens: int,
        completion_tokens: int,
        status_code: int,
        error_code: str | None,
    ) -> None:
        cloud_equiv_usd = self._estimate_cloud_usd(prompt_tokens, completion_tokens)
        executed_locally = provider_used == "vllm"
        estimated_cost_usd = 0.0 if executed_locally else cloud_equiv_usd
        estimated_saved_usd = cloud_equiv_usd if (executed_locally and status_code == 200) else 0.0

        await self._repo.insert_request_log(
            RequestLogCreate(
                id=request_id,
                session_id=session_id,
                timestamp=datetime.now(UTC).isoformat(),
                risk_level=decision.risk_level.value,
                route_taken=decision.route.value,
                provider_used=provider_used,
                model_used=model_used,
                fallback_used=fallback_used,
                sanitized_preview=None,
                classification_ms=classification_ms,
                inference_ms=inference_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                estimated_cost_usd=estimated_cost_usd,
                estimated_saved_usd=estimated_saved_usd,
                status_code=status_code,
                error_code=error_code,
            )
        )
        await self._repo.insert_pii_detections(
            request_id=request_id,
            detections=[
                DetectionLogCreate(
                    entity_type=ev.entity.entity_type,
                    detector_source=ev.entity.source.value,
                    confidence=ev.entity.confidence,
                    action_taken=ev.action_taken.value,
                )
                for ev in decision.evaluated_entities
            ],
        )

    @staticmethod
    def _build_headers(
        *,
        request_id: str,
        decision: PolicyDecision,
        session_tainted: bool,
        fallback_used: bool,
        classification_ms: int,
    ) -> dict[str, str]:
        return {
            "X-Request-Id": request_id,
            "X-Privacy-Route": decision.route.value,
            "X-Risk-Level": decision.risk_level.value,
            "X-Entities-Detected": str(len(decision.evaluated_entities)),
            "X-Session-Tainted": "true" if session_tainted else "false",
            "X-Fallback-Used": "true" if fallback_used else "false",
            "X-Classification-Ms": str(classification_ms),
        }
