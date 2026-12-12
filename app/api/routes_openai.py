"""OpenAI-compatible gateway endpoints (/v1/chat/completions, /v1/models)."""

import uuid

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.api.schemas import (
    ChatCompletionRequest,
    ModelInfo,
    ModelsListResponse,
    PrivacyErrorDetail,
    PrivacyErrorResponse,
)
from app.router.orchestrator import CloudUpstreamError, PrivacyBlockError

router = APIRouter(prefix="/v1", tags=["openai-compatible"])


@router.post("/chat/completions")
async def create_chat_completion(
    payload: ChatCompletionRequest,
    request: Request,
) -> JSONResponse:
    """Route an OpenAI chat completion request with Fail-Closed privacy enforcement."""
    request_id = str(uuid.uuid4())

    if payload.stream:
        error_body = PrivacyErrorResponse(
            error=PrivacyErrorDetail(
                code="STREAMING_NOT_IMPLEMENTED",
                message="SSE streaming is scheduled for Phase 2. Set stream=false in Phase 1.",
                request_id=request_id,
            )
        )
        return JSONResponse(
            status_code=501,
            content=error_body.model_dump(),
            headers={"X-Request-Id": request_id},
        )

    orchestrator = request.app.state.orchestrator
    try:
        result = await orchestrator.handle_chat_completion(payload, request_id=request_id)
    except PrivacyBlockError as exc:
        error_body = PrivacyErrorResponse(
            error=PrivacyErrorDetail(
                code="PRIVACY_BLOCK_LOCAL_UNAVAILABLE",
                message=exc.message,
                request_id=exc.request_id,
            )
        )
        return JSONResponse(
            status_code=503,
            content=error_body.model_dump(),
            headers=exc.headers,
        )
    except CloudUpstreamError as exc:
        error_body = PrivacyErrorResponse(
            error=PrivacyErrorDetail(
                code=exc.code,
                message=exc.message,
                request_id=exc.request_id,
            )
        )
        return JSONResponse(
            status_code=502,
            content=error_body.model_dump(),
            headers=exc.headers,
        )

    return JSONResponse(
        status_code=200,
        content=result.response.model_dump(),
        headers=result.headers,
    )


@router.get("/models", response_model=ModelsListResponse)
async def list_models(request: Request) -> ModelsListResponse:
    """Return virtual router model and configured local/cloud models."""
    settings = request.app.state.settings
    return ModelsListResponse(
        data=[
            ModelInfo(id="privacy-router-auto", owned_by="hybrid-privacy-router"),
            ModelInfo(id=settings.vllm_model, owned_by="vllm-local"),
            ModelInfo(id=settings.cloud_model, owned_by=settings.cloud_provider),
        ]
    )
