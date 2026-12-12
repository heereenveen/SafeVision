"""Abstract provider interface, shared models, and exception hierarchy."""

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass, field


class ProviderError(Exception):
    """Base error raised by LLM provider adapters."""


class ProviderUnavailableError(ProviderError):
    """Raised when a provider cannot be reached or returns server errors."""


class ProviderTimeoutError(ProviderUnavailableError):
    """Raised when a provider request times out."""


class ProviderHTTPError(ProviderError):
    """Raised on non-retryable HTTP errors from a provider."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class LLMMessage:
    """Single chat message passed to a provider."""

    role: str
    content: str


@dataclass(frozen=True, slots=True)
class TokenUsage:
    """Token consumption reported by a provider."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


@dataclass(frozen=True, slots=True)
class LLMResponse:
    """Normalized non-streaming response from an LLM provider."""

    id: str
    model: str
    content: str
    finish_reason: str = "stop"
    usage: TokenUsage = field(default_factory=TokenUsage)


@dataclass(frozen=True, slots=True)
class StreamChunk:
    """Single delta chunk for streaming responses (used in Phase 2)."""

    id: str
    model: str
    delta_content: str = ""
    finish_reason: str | None = None


@dataclass(frozen=True, slots=True)
class ProviderHealth:
    """Provider health check snapshot."""

    provider: str
    available: bool
    model: str
    latency_ms: int | None = None
    detail: str | None = None


class BaseLLMProvider(ABC):
    """Abstract async interface implemented by local and cloud LLM adapters."""

    @abstractmethod
    async def generate(
        self,
        messages: list[LLMMessage],
        model: str,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        """Execute a non-streaming chat completion."""

    @abstractmethod
    async def stream(
        self,
        messages: list[LLMMessage],
        model: str,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> AsyncIterator[StreamChunk]:
        """Execute a streaming chat completion."""

    @abstractmethod
    async def health_check(self) -> ProviderHealth:
        """Check whether the provider endpoint is reachable."""

    @abstractmethod
    async def aclose(self) -> None:
        """Release underlying HTTP resources."""


def parse_openai_chat_response(data: dict, fallback_model: str) -> LLMResponse:
    """Parse an OpenAI-compatible /chat/completions JSON payload safely."""
    choices = data.get("choices") or []
    if not choices:
        raise ProviderUnavailableError("Provider returned empty choices list")

    first = choices[0]
    message = first.get("message") or {}
    content = message.get("content")
    if content is None:
        content = ""

    usage_raw = data.get("usage") or {}
    prompt_tokens = int(usage_raw.get("prompt_tokens") or 0)
    completion_tokens = int(usage_raw.get("completion_tokens") or 0)
    total_tokens = int(usage_raw.get("total_tokens") or (prompt_tokens + completion_tokens))

    return LLMResponse(
        id=str(data.get("id") or "chatcmpl-local"),
        model=str(data.get("model") or fallback_model),
        content=str(content),
        finish_reason=str(first.get("finish_reason") or "stop"),
        usage=TokenUsage(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
        ),
    )
