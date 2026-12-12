"""Pydantic v2 API schemas matching TECH_SPEC sections 3.3 and 6.2."""

from typing import Literal

from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    """OpenAI-compatible chat message."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str


class PrivacyOptions(BaseModel):
    """Optional privacy routing overrides supplied by clients."""

    session_id: str | None = Field(default=None, min_length=1, max_length=128)
    force_local: bool = False
    history_policy: Literal["STICKY_LOCAL", "SANITIZE_HISTORY"] = "STICKY_LOCAL"
    enable_semantic_layer: bool = False
    return_inspection: bool = True


class ChatCompletionRequest(BaseModel):
    """OpenAI-compatible /v1/chat/completions request with privacy extensions."""

    model: str = "privacy-router-auto"
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=1)
    privacy_options: PrivacyOptions = Field(default_factory=PrivacyOptions)


class ChoiceMessage(BaseModel):
    """Assistant message inside a completion choice."""

    role: str = "assistant"
    content: str


class Choice(BaseModel):
    """Completion choice item."""

    index: int = 0
    message: ChoiceMessage
    finish_reason: str = "stop"


class UsageInfo(BaseModel):
    """Token usage summary."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


class DetectionMetadata(BaseModel):
    """Non-sensitive summary of a detected entity."""

    entity_type: str
    source: str
    confidence: float
    action: str


class PrivacyMetadata(BaseModel):
    """Routing and inspection metadata returned when return_inspection=true."""

    route_taken: str
    risk_level: str
    sanitized_prompt: str | None = None
    detections: list[DetectionMetadata] = Field(default_factory=list)
    unmapped_placeholders_count: int = 0
    classification_ms: int
    inference_ms: int


class ChatCompletionResponse(BaseModel):
    """OpenAI-compatible response with optional privacy_metadata."""

    id: str
    object: str = "chat.completion"
    model: str
    choices: list[Choice]
    usage: UsageInfo
    privacy_metadata: PrivacyMetadata | None = None


class PrivacyErrorDetail(BaseModel):
    """Error detail payload for Fail-Closed and gateway errors."""

    code: str
    message: str
    request_id: str


class PrivacyErrorResponse(BaseModel):
    """Top-level error wrapper matching TECH_SPEC section 3.3."""

    error: PrivacyErrorDetail


class ModelInfo(BaseModel):
    """Entry in GET /v1/models."""

    id: str
    object: str = "model"
    owned_by: str


class ModelsListResponse(BaseModel):
    """Response for GET /v1/models."""

    object: str = "list"
    data: list[ModelInfo]


class ComponentHealth(BaseModel):
    """Health snapshot of an individual subsystem."""

    available: bool
    detail: str | None = None
    model: str | None = None
    latency_ms: int | None = None
    journal_mode: str | None = None


class HealthResponse(BaseModel):
    """Response for GET /health."""

    status: Literal["ok", "degraded"]
    sqlite: ComponentHealth
    ner: ComponentHealth
    vllm: ComponentHealth
    cloud: ComponentHealth
