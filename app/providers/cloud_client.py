"""Cloud OpenAI-compatible provider adapter with retry policy."""

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable

import httpx

from app.providers.base import (
    BaseLLMProvider,
    LLMMessage,
    LLMResponse,
    ProviderHealth,
    ProviderHTTPError,
    ProviderTimeoutError,
    ProviderUnavailableError,
    StreamChunk,
    parse_openai_chat_response,
)

RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 502, 503, 504})


class OpenAIProvider(BaseLLMProvider):
    """Async OpenAI provider with exponential backoff retries on transient HTTP statuses."""

    def __init__(
        self,
        api_key: str,
        default_model: str,
        base_url: str = "https://api.openai.com/v1",
        max_retries: int = 2,
        backoff_base_seconds: float = 0.5,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._default_model = default_model
        self._max_retries = max_retries
        self._backoff_base_seconds = backoff_base_seconds
        self._sleep = sleep_fn
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=self._base_url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=httpx.Timeout(connect=5.0, read=60.0, write=10.0, pool=5.0),
        )

    async def generate(
        self,
        messages: list[LLMMessage],
        model: str,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        target_model = model or self._default_model
        payload: dict[str, object] = {
            "model": target_model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": False,
        }
        if temperature is not None:
            payload["temperature"] = temperature
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens

        last_error: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                response = await self._client.post("/chat/completions", json=payload)
            except httpx.TimeoutException as exc:
                raise ProviderTimeoutError("OpenAI request timed out") from exc
            except httpx.HTTPError as exc:
                raise ProviderUnavailableError(
                    f"OpenAI connection error: {type(exc).__name__}"
                ) from exc

            if response.status_code in RETRYABLE_STATUS_CODES:
                last_error = ProviderUnavailableError(
                    f"OpenAI returned transient status {response.status_code}"
                )
                if attempt < self._max_retries:
                    await self._sleep(self._backoff_base_seconds * (2**attempt))
                    continue
                raise last_error

            if response.status_code >= 500:
                raise ProviderUnavailableError(
                    f"OpenAI returned server status {response.status_code}"
                )
            if response.status_code >= 400:
                raise ProviderHTTPError(
                    response.status_code,
                    f"OpenAI rejected request with status {response.status_code}",
                )

            return parse_openai_chat_response(response.json(), fallback_model=target_model)

        assert last_error is not None
        raise last_error

    async def stream(
        self,
        messages: list[LLMMessage],
        model: str,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> AsyncIterator[StreamChunk]:
        raise NotImplementedError("Streaming is not implemented in Phase 1")
        yield  # pragma: no cover

    async def health_check(self) -> ProviderHealth:
        if not self._api_key or self._api_key == "sk-replace-me":
            return ProviderHealth(
                provider="openai",
                available=False,
                model=self._default_model,
                detail="API key not configured",
            )
        started = time.perf_counter()
        try:
            response = await self._client.get("/models", timeout=3.0)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            available = response.status_code == 200
            return ProviderHealth(
                provider="openai",
                available=available,
                model=self._default_model,
                latency_ms=elapsed_ms,
                detail=None if available else f"HTTP {response.status_code}",
            )
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            return ProviderHealth(
                provider="openai",
                available=False,
                model=self._default_model,
                latency_ms=elapsed_ms,
                detail=type(exc).__name__,
            )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
