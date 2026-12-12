"""FastAPI application entrypoint, lifespan management, and pure ASGI body-limit guard."""

import json
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.routes_audit import router as audit_router
from app.api.routes_openai import router as openai_router
from app.api.schemas import PrivacyErrorDetail, PrivacyErrorResponse
from app.classifier.base import Layer1Pipeline
from app.classifier.entropy_detector import EntropyDetector
from app.classifier.regex_detector import RegexDetector
from app.core.config import Settings, get_settings
from app.core.crypto import VaultCrypto
from app.core.logging import configure_logging
from app.db.database import Database
from app.db.repository import Repository
from app.providers.cloud_client import OpenAIProvider
from app.providers.vllm_client import VLLMProvider
from app.router.orchestrator import ExecutionOrchestrator
from app.router.policy_engine import PolicyEngine

logger = logging.getLogger(__name__)

ASGIReceive = Callable[[], Awaitable[dict[str, Any]]]
ASGISend = Callable[[dict[str, Any]], Awaitable[None]]
ASGIApp = Callable[[dict[str, Any], ASGIReceive, ASGISend], Awaitable[None]]


class _PayloadTooLargeError(Exception):
    """Internal signal raised when streamed request body exceeds MAX_REQUEST_BODY_BYTES."""


class MaxBodySizeMiddleware:
    """Pure ASGI middleware enforcing MAX_REQUEST_BODY_BYTES without buffering SSE."""

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: ASGIReceive,
        send: ASGISend,
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for header_name, header_value in scope.get("headers", ()):
            if header_name.lower() == b"content-length":
                try:
                    content_length = int(header_value.decode("ascii"))
                except ValueError:
                    content_length = 0
                if content_length > self.max_body_bytes:
                    await self._send_413(send)
                    return
                break

        total_bytes = 0
        response_started = False

        async def limited_receive() -> dict[str, Any]:
            nonlocal total_bytes
            message = await receive()
            if message["type"] == "http.request":
                total_bytes += len(message.get("body", b""))
                if total_bytes > self.max_body_bytes:
                    raise _PayloadTooLargeError()
            return message

        async def tracked_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _PayloadTooLargeError:
            if not response_started:
                await self._send_413(send)

    async def _send_413(self, send: ASGISend) -> None:
        request_id = str(uuid.uuid4())
        body = json.dumps(
            {
                "error": {
                    "code": "PAYLOAD_TOO_LARGE",
                    "message": (
                        f"Request body exceeds limit of {self.max_body_bytes} bytes."
                    ),
                    "request_id": request_id,
                }
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"x-request-id", request_id.encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application."""
    app_settings = settings or get_settings()
    configure_logging(app_settings.log_level)

    # Fail-fast cryptographic key validation at startup.
    vault_crypto = VaultCrypto(
        encryption_key=app_settings.vault_encryption_key.get_secret_value(),
        hmac_key=app_settings.vault_hmac_key.get_secret_value(),
    )

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        db = Database(app_settings.sqlite_db_path)
        await db.init_db()
        repository = Repository(db)

        vllm_provider = VLLMProvider(
            base_url=app_settings.vllm_base_url,
            api_key=app_settings.vllm_api_key.get_secret_value(),
            default_model=app_settings.vllm_model,
        )
        cloud_provider = OpenAIProvider(
            api_key=app_settings.cloud_api_key.get_secret_value(),
            default_model=app_settings.cloud_model,
            base_url=app_settings.cloud_base_url,
        )
        pipeline = Layer1Pipeline(detectors=[RegexDetector(), EntropyDetector()])
        policy_engine = PolicyEngine()
        orchestrator = ExecutionOrchestrator(
            pipeline=pipeline,
            policy_engine=policy_engine,
            vllm_provider=vllm_provider,
            cloud_provider=cloud_provider,
            repository=repository,
            settings=app_settings,
        )

        fastapi_app.state.settings = app_settings
        fastapi_app.state.vault_crypto = vault_crypto
        fastapi_app.state.database = db
        fastapi_app.state.repository = repository
        fastapi_app.state.vllm_provider = vllm_provider
        fastapi_app.state.cloud_provider = cloud_provider
        fastapi_app.state.pipeline = pipeline
        fastapi_app.state.policy_engine = policy_engine
        fastapi_app.state.orchestrator = orchestrator

        logger.info("Hybrid Privacy Router Phase 1 started")
        try:
            yield
        finally:
            await vllm_provider.aclose()
            await cloud_provider.aclose()
            logger.info("Hybrid Privacy Router stopped")

    fastapi_app = FastAPI(
        title="Hybrid Privacy Router",
        version="0.1.0",
        lifespan=lifespan,
    )
    fastapi_app.add_middleware(
        MaxBodySizeMiddleware,
        max_body_bytes=app_settings.max_request_body_bytes,
    )
    fastapi_app.include_router(openai_router)
    fastapi_app.include_router(audit_router)

    @fastapi_app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        del request
        request_id = str(uuid.uuid4())
        logger.error(
            "Unhandled gateway error",
            extra={"request_id": request_id, "error_code": type(exc).__name__},
        )
        payload = PrivacyErrorResponse(
            error=PrivacyErrorDetail(
                code="INTERNAL_GATEWAY_ERROR",
                message="An internal error occurred while processing the request.",
                request_id=request_id,
            )
        )
        return JSONResponse(
            status_code=500,
            content=payload.model_dump(),
            headers={"X-Request-Id": request_id},
        )

    return fastapi_app


def get_app() -> FastAPI:
    """Lazy ASGI app factory for uvicorn (`uvicorn app.main:get_app --factory`)."""
    return create_app()


def __getattr__(name: str) -> FastAPI:
    """Resolve `app.main:app` lazily so importing `create_app` in tests needs no .env."""
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
