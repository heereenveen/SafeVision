"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings with fail-fast validation for security keys."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    # Server
    app_host: str = "127.0.0.1"
    app_port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"
    max_request_body_bytes: int = Field(default=524288, gt=0)

    # Database & Vault
    sqlite_db_path: str = "./data/privacy_router.db"
    vault_ttl_minutes: int = Field(default=30, gt=0)
    vault_encryption_key: SecretStr
    vault_hmac_key: SecretStr

    # Local vLLM
    vllm_base_url: str = "http://localhost:8001/v1"
    vllm_model: str = "Qwen/Qwen2.5-3B-Instruct-AWQ"
    vllm_api_key: SecretStr = SecretStr("local-token")

    # Cloud Provider
    cloud_provider: Literal["openai"] = "openai"
    cloud_base_url: str = "https://api.openai.com/v1"
    cloud_api_key: SecretStr = SecretStr("sk-replace-me")
    cloud_model: str = "gpt-4o-mini"
    cloud_input_cost_per_1m: float = Field(default=0.15, ge=0.0)
    cloud_output_cost_per_1m: float = Field(default=0.60, ge=0.0)

    # Routing & Classifier
    ner_model_path: str = "urchade/gliner_multi-v2.1"
    ner_use_onnx: bool = True
    enable_semantic_layer: bool = False
    allow_cloud_to_local_fallback: bool = True
    default_history_policy: Literal["STICKY_LOCAL", "SANITIZE_HISTORY"] = "STICKY_LOCAL"

    @field_validator("vault_encryption_key")
    @classmethod
    def _validate_fernet_key(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if not raw:
            raise ValueError("VAULT_ENCRYPTION_KEY must not be empty")
        try:
            Fernet(raw.encode("utf-8"))
        except Exception as exc:
            # Never include the secret value in validation error messages.
            raise ValueError("VAULT_ENCRYPTION_KEY must be a valid Fernet key") from exc
        return SecretStr(raw)

    @field_validator("vault_hmac_key")
    @classmethod
    def _validate_hmac_key(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if len(raw) < 32:
            raise ValueError("VAULT_HMAC_KEY must be at least 32 characters long")
        return SecretStr(raw)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings loaded from environment."""
    return Settings()
