"""Integration tests for Phase 1 FastAPI gateway, routing, Fail-Closed, and audit logs."""

import logging

import httpx
import pytest
import respx

from app.classifier.base import ClassifierError
from app.core.config import Settings
from app.db.database import Database


def _openai_ok_payload(content: str = "Cloud response", model: str = "gpt-4o-mini") -> dict:
    return {
        "id": "chatcmpl-cloud-1",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
    }


def _vllm_ok_payload(content: str = "Local vLLM response") -> dict:
    return {
        "id": "chatcmpl-local-1",
        "object": "chat.completion",
        "model": "Qwen/Qwen2.5-3B-Instruct-AWQ",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 30, "completion_tokens": 15, "total_tokens": 45},
    }


@pytest.mark.asyncio
async def test_1_clean_public_request_routes_to_cloud_direct(
    api_client: tuple[httpx.AsyncClient, Settings],
) -> None:
    client, settings = api_client
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock_router:
        cloud_route = mock_router.post(f"{settings.cloud_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_openai_ok_payload())
        )
        vllm_route = mock_router.post(f"{settings.vllm_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_vllm_ok_payload())
        )

        resp = await client.post(
            "/v1/chat/completions",
            json={
                "model": "privacy-router-auto",
                "stream": False,
                "messages": [{"role": "user", "content": "Explain Python asyncio event loop."}],
                "privacy_options": {"session_id": "sess-public-1", "return_inspection": True},
            },
        )

    assert resp.status_code == 200
    assert cloud_route.call_count == 1
    assert vllm_route.call_count == 0
    sent_payload = cloud_route.calls[0].request.read().decode("utf-8")
    assert settings.cloud_model in sent_payload
    assert "privacy-router-auto" not in sent_payload

    for header in (
        "X-Request-Id",
        "X-Privacy-Route",
        "X-Risk-Level",
        "X-Entities-Detected",
        "X-Session-Tainted",
        "X-Fallback-Used",
        "X-Classification-Ms",
    ):
        assert header in resp.headers
    assert resp.headers["X-Privacy-Route"] == "CLOUD_DIRECT"
    assert resp.headers["X-Risk-Level"] == "PUBLIC"
    assert resp.headers["X-Session-Tainted"] == "false"
    assert resp.headers["X-Fallback-Used"] == "false"

    body = resp.json()
    assert body["privacy_metadata"]["sanitized_prompt"] is None
    assert body["privacy_metadata"]["route_taken"] == "CLOUD_DIRECT"


@pytest.mark.asyncio
async def test_2_secret_routes_local_and_session_taint_is_monotonic(
    api_client: tuple[httpx.AsyncClient, Settings],
) -> None:
    client, settings = api_client
    secret_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"

    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock_router:
        cloud_route = mock_router.post(f"{settings.cloud_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_openai_ok_payload())
        )
        vllm_route = mock_router.post(f"{settings.vllm_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_vllm_ok_payload())
        )

        r1 = await client.post(
            "/v1/chat/completions",
            json={
                "model": "privacy-router-auto",
                "messages": [{"role": "user", "content": f"Check key {secret_key}"}],
                "privacy_options": {"session_id": "sess-taint-1"},
            },
        )
        assert r1.status_code == 200
        assert vllm_route.call_count == 1
        assert cloud_route.call_count == 0
        assert r1.headers["X-Privacy-Route"] == "LOCAL_ONLY"
        assert r1.headers["X-Risk-Level"] == "RESTRICTED"
        assert r1.headers["X-Session-Tainted"] == "true"

        # Clean follow-up turn in the same session must not reset is_tainted or highest_risk_level.
        r2 = await client.post(
            "/v1/chat/completions",
            json={
                "model": "privacy-router-auto",
                "messages": [{"role": "user", "content": "Hello again!"}],
                "privacy_options": {"session_id": "sess-taint-1"},
            },
        )
        assert r2.status_code == 200
        assert r2.headers["X-Session-Tainted"] == "true"

    db = Database(settings.sqlite_db_path)
    async with db.connection() as conn:
        row = await (
            await conn.execute(
                "SELECT is_tainted, highest_risk_level FROM sessions "
                "WHERE session_id='sess-taint-1';"
            )
        ).fetchone()
        assert row is not None
        assert int(row["is_tainted"]) == 1
        assert row["highest_risk_level"] == "RESTRICTED"


@pytest.mark.asyncio
async def test_3_fail_closed_503_when_vllm_unavailable_for_restricted_and_internal(
    api_client: tuple[httpx.AsyncClient, Settings],
) -> None:
    client, settings = api_client
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock_router:
        cloud_route = mock_router.post(f"{settings.cloud_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_openai_ok_payload())
        )
        mock_router.post(f"{settings.vllm_base_url}/chat/completions").mock(
            side_effect=httpx.ConnectError("vLLM unreachable")
        )

        # RESTRICTED secret
        resp_restricted = await client.post(
            "/v1/chat/completions",
            json={
                "messages": [{"role": "user", "content": "My RNOKPP is 3123456789"}],
                "privacy_options": {"session_id": "sess-503-restricted"},
            },
        )
        # INTERNAL PII (EMAIL) in Phase 1 also routes LOCAL_ONLY -> Fail-Closed 503
        resp_internal = await client.post(
            "/v1/chat/completions",
            json={
                "messages": [{"role": "user", "content": "Contact ivan@example.ua"}],
                "privacy_options": {"session_id": "sess-503-internal"},
            },
        )

    assert cloud_route.call_count == 0
    for resp, expected_risk in ((resp_restricted, "RESTRICTED"), (resp_internal, "INTERNAL")):
        assert resp.status_code == 503
        payload = resp.json()
        assert payload["error"]["code"] == "PRIVACY_BLOCK_LOCAL_UNAVAILABLE"
        assert payload["error"]["request_id"] == resp.headers["X-Request-Id"]
        assert resp.headers["X-Privacy-Route"] == "LOCAL_ONLY"
        assert resp.headers["X-Risk-Level"] == expected_risk
        assert resp.headers["X-Fallback-Used"] == "false"
        assert "X-Entities-Detected" in resp.headers
        assert "X-Session-Tainted" in resp.headers
        assert "X-Classification-Ms" in resp.headers


@pytest.mark.asyncio
async def test_4_fail_closed_on_classifier_exception(
    api_client: tuple[httpx.AsyncClient, Settings],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, settings = api_client

    def _boom(*args, **kwargs):
        raise ClassifierError("Simulated classifier failure")

    monkeypatch.setattr("app.classifier.base.Layer1Pipeline.classify_messages", _boom)

    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock_router:
        cloud_route = mock_router.post(f"{settings.cloud_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_openai_ok_payload())
        )
        vllm_route = mock_router.post(f"{settings.vllm_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_vllm_ok_payload())
        )

        resp = await client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Normal text"}]},
        )

    assert resp.status_code == 200
    assert cloud_route.call_count == 0
    assert vllm_route.call_count == 1
    assert resp.headers["X-Privacy-Route"] == "LOCAL_ONLY"
    assert resp.headers["X-Risk-Level"] == "RESTRICTED"


@pytest.mark.asyncio
async def test_5_cloud_fallback_retries_and_audit_logging(
    api_client: tuple[httpx.AsyncClient, Settings],
) -> None:
    client, settings = api_client

    async def _no_sleep(_: float) -> None:
        return None

    # Avoid sleeping during retry backoff in unit/integration tests.
    from app.api.routes_openai import router as _unused  # noqa: F401

    transport_app = client._transport.app  # type: ignore[attr-defined]
    transport_app.state.cloud_provider._sleep = _no_sleep

    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock_router:
        cloud_route = mock_router.post(f"{settings.cloud_base_url}/chat/completions").mock(
            return_value=httpx.Response(503, json={"error": "upstream unavailable"})
        )
        vllm_route = mock_router.post(f"{settings.vllm_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_vllm_ok_payload("Fallback local answer"))
        )

        resp = await client.post(
            "/v1/chat/completions",
            json={
                "model": "privacy-router-auto",
                "messages": [{"role": "user", "content": "Explain HTTP status codes."}],
                "privacy_options": {"session_id": "sess-fallback-1"},
            },
        )

    assert resp.status_code == 200
    assert cloud_route.call_count == 3  # 1 initial + 2 retries
    assert vllm_route.call_count == 1
    assert resp.headers["X-Privacy-Route"] == "CLOUD_DIRECT"
    assert resp.headers["X-Fallback-Used"] == "true"

    db = Database(settings.sqlite_db_path)
    async with db.connection() as conn:
        row = await (
            await conn.execute(
                """
                SELECT provider_used, model_used, route_taken, fallback_used,
                       estimated_cost_usd, estimated_saved_usd
                FROM requests_log WHERE session_id='sess-fallback-1';
                """
            )
        ).fetchone()
        assert row is not None
        assert row["provider_used"] == "vllm"
        assert row["model_used"] == settings.vllm_model
        assert row["route_taken"] == "CLOUD_DIRECT"
        assert int(row["fallback_used"]) == 1
        assert float(row["estimated_cost_usd"]) == 0.0
        assert float(row["estimated_saved_usd"]) > 0.0

    # When fallback is disabled, 502 must be returned.
    transport_app.state.settings.allow_cloud_to_local_fallback = False
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock_router:
        mock_router.post(f"{settings.cloud_base_url}/chat/completions").mock(
            return_value=httpx.Response(503, json={"error": "still down"})
        )
        resp_502 = await client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Explain HTTP status codes."}]},
        )
    assert resp_502.status_code == 502


@pytest.mark.asyncio
async def test_6_zero_secret_leakage_in_logs_and_sqlite(
    api_client: tuple[httpx.AsyncClient, Settings],
    caplog: pytest.LogCaptureFixture,
) -> None:
    client, settings = api_client
    secret_key = "sk-proj-UltraSecretLeakCheck9876543210"
    secret_prompt = f"Please keep this secret safe: {secret_key}"

    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock_router:
        mock_router.post(f"{settings.vllm_base_url}/chat/completions").mock(
            return_value=httpx.Response(200, json=_vllm_ok_payload())
        )
        with caplog.at_level(logging.INFO):
            resp = await client.post(
                "/v1/chat/completions",
                json={"messages": [{"role": "user", "content": secret_prompt}]},
            )

    assert resp.status_code == 200
    assert secret_key not in caplog.text
    assert secret_prompt not in caplog.text

    db = Database(settings.sqlite_db_path)
    async with db.connection() as conn:
        req_rows = await (await conn.execute("SELECT * FROM requests_log;")).fetchall()
        det_rows = await (await conn.execute("SELECT * FROM pii_detections;")).fetchall()
        for row in req_rows:
            row_str = str(dict(row))
            assert secret_key not in row_str
            assert secret_prompt not in row_str
        for row in det_rows:
            row_str = str(dict(row))
            assert secret_key not in row_str
            assert secret_prompt not in row_str


@pytest.mark.asyncio
async def test_7_request_body_size_limit_returns_413(
    api_client: tuple[httpx.AsyncClient, Settings],
) -> None:
    client, settings = api_client
    oversized = "x" * (settings.max_request_body_bytes + 1024)
    resp = await client.post(
        "/v1/chat/completions",
        json={"messages": [{"role": "user", "content": oversized}]},
    )
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


@pytest.mark.asyncio
async def test_8_streaming_returns_501_in_phase_1(
    api_client: tuple[httpx.AsyncClient, Settings],
) -> None:
    client, _ = api_client
    resp = await client.post(
        "/v1/chat/completions",
        json={"stream": True, "messages": [{"role": "user", "content": "Hello"}]},
    )
    assert resp.status_code == 501
    assert resp.json()["error"]["code"] == "STREAMING_NOT_IMPLEMENTED"


@pytest.mark.asyncio
async def test_9_health_and_models_endpoints(
    api_client: tuple[httpx.AsyncClient, Settings],
) -> None:
    client, settings = api_client
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock_router:
        mock_router.get(f"{settings.vllm_base_url}/models").mock(
            return_value=httpx.Response(200, json={"data": [{"id": settings.vllm_model}]})
        )
        mock_router.get(f"{settings.cloud_base_url}/models").mock(
            return_value=httpx.Response(200, json={"data": [{"id": settings.cloud_model}]})
        )

        health_resp = await client.get("/health")
        models_resp = await client.get("/v1/models")

    assert health_resp.status_code == 200
    health = health_resp.json()
    assert health["status"] == "ok"
    assert health["sqlite"]["available"] is True
    assert health["sqlite"]["journal_mode"] == "wal"
    assert health["vllm"]["available"] is True
    assert health["cloud"]["available"] is True
    assert health["ner"]["available"] is False

    assert models_resp.status_code == 200
    model_ids = [m["id"] for m in models_resp.json()["data"]]
    assert model_ids == ["privacy-router-auto", settings.vllm_model, settings.cloud_model]
