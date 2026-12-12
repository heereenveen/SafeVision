"""Health endpoint for FastAPI, SQLite WAL, NER placeholder, vLLM, and cloud provider."""

from fastapi import APIRouter, Request

from app.api.schemas import ComponentHealth, HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health_check(request: Request) -> HealthResponse:
    """Report live health of SQLite WAL, local vLLM, and configured cloud provider."""
    repo = request.app.state.repository
    vllm = request.app.state.vllm_provider
    cloud = request.app.state.cloud_provider

    db_status = await repo.check_health()
    vllm_status = await vllm.health_check()
    cloud_status = await cloud.health_check()

    sqlite_health = ComponentHealth(
        available=bool(db_status["available"]),
        journal_mode=str(db_status["journal_mode"]),
    )
    ner_health = ComponentHealth(
        available=False,
        detail="Phase 2 (GLiNER ONNX CPU) not enabled in Phase 1",
    )
    vllm_health = ComponentHealth(
        available=vllm_status.available,
        model=vllm_status.model,
        latency_ms=vllm_status.latency_ms,
        detail=vllm_status.detail,
    )
    cloud_health = ComponentHealth(
        available=cloud_status.available,
        model=cloud_status.model,
        latency_ms=cloud_status.latency_ms,
        detail=cloud_status.detail,
    )

    overall = "ok" if sqlite_health.available else "degraded"
    return HealthResponse(
        status=overall,
        sqlite=sqlite_health,
        ner=ner_health,
        vllm=vllm_health,
        cloud=cloud_health,
    )
