"""Local vLLM OpenAI-compatible HTTP provider adapter."""

import time
from collections.abc import AsyncIterator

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


class VLLMProvider(BaseLLMProvider):
    """Async client for local vLLM server (no cloud fallback, strict timeouts)."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        default_model: str,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._default_model = default_model
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=self._base_url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=httpx.Timeout(connect=3.0, read=120.0, write=10.0, pool=5.0),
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

        try:
            response = await self._client.post("/chat/completions", json=payload)
        except httpx.TimeoutException as exc:
            raise ProviderTimeoutError("Local vLLM request timed out") from exc
        except httpx.HTTPError as exc:
            raise ProviderUnavailableError(
                f"Local vLLM connection error: {type(exc).__name__}"
            ) from exc

        if response.status_code >= 500:
            raise ProviderUnavailableError(
                f"Local vLLM returned server status {response.status_code}"
            )
        if response.status_code >= 400:
            raise ProviderHTTPError(
                response.status_code,
                f"Local vLLM rejected request with status {response.status_code}",
            )

        return parse_openai_chat_response(response.json(), fallback_model=target_model)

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
        started = time.perf_counter()
        try:
            response = await self._client.get("/models", timeout=3.0)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            available = response.status_code == 200
            return ProviderHealth(
                provider="vllm",
                available=available,
                model=self._default_model,
                latency_ms=elapsed_ms,
                detail=None if available else f"HTTP {response.status_code}",
            )
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            return ProviderHealth(
                provider="vllm",
                available=False,
                model=self._default_model,
                latency_ms=elapsed_ms,
                detail=type(exc).__name__,
            )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
