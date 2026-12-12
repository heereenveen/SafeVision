"""Shared pytest fixtures for Phase 1 unit and integration tests."""

import secrets
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from cryptography.fernet import Fernet

from app.core.config import Settings
from app.main import create_app


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Return isolated Settings backed by a temporary SQLite WAL database."""
    return Settings(
        _env_file=None,
        app_host="127.0.0.1",
        app_port=8000,
        log_level="INFO",
        max_request_body_bytes=524288,
        sqlite_db_path=str(tmp_path / "privacy_router.db"),
        vault_ttl_minutes=30,
        vault_encryption_key=Fernet.generate_key().decode("utf-8"),
        vault_hmac_key=secrets.token_hex(32),
        vllm_base_url="http://vllm.local/v1",
        vllm_model="Qwen/Qwen2.5-3B-Instruct-AWQ",
        vllm_api_key="local-token",
        cloud_provider="openai",
        cloud_base_url="https://api.openai.com/v1",
        cloud_api_key="sk-test-cloud-key-1234567890",
        cloud_model="gpt-4o-mini",
        cloud_input_cost_per_1m=0.15,
        cloud_output_cost_per_1m=0.60,
        allow_cloud_to_local_fallback=True,
    )


@pytest.fixture
async def api_client(test_settings: Settings) -> AsyncIterator[tuple[httpx.AsyncClient, Settings]]:
    """Create FastAPI app with active lifespan and an in-process AsyncClient."""
    app = create_app(test_settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client, test_settings
