"""Unit tests for app.core (Settings, VaultCrypto, SanitizedLogFilter)."""

import logging
import secrets

import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from app.core.config import Settings
from app.core.crypto import VaultCrypto, VaultCryptoError
from app.core.logging import JsonLogFormatter, SanitizedLogFilter


def test_settings_fail_fast_on_invalid_keys() -> None:
    bad_fernet = "not-a-valid-fernet-key-secret-value"
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            _env_file=None,
            vault_encryption_key=bad_fernet,
            vault_hmac_key=secrets.token_hex(32),
        )
    assert bad_fernet not in str(exc_info.value)

    short_hmac = "too-short-hmac-secret"
    with pytest.raises(ValidationError) as exc_info2:
        Settings(
            _env_file=None,
            vault_encryption_key=Fernet.generate_key().decode("utf-8"),
            vault_hmac_key=short_hmac,
        )
    assert short_hmac not in str(exc_info2.value)


def test_vault_crypto_roundtrip_and_blind_index() -> None:
    crypto = VaultCrypto(
        encryption_key=Fernet.generate_key().decode("utf-8"),
        hmac_key=secrets.token_hex(32),
    )
    plaintext = "Sensitive Token Value"
    encrypted = crypto.encrypt(plaintext)
    assert encrypted != plaintext.encode("utf-8")
    assert crypto.decrypt(encrypted) == plaintext

    idx1 = crypto.compute_blind_index("sess-1", "EMAIL", "  User@Example.UA ")
    idx2 = crypto.compute_blind_index("sess-1", "EMAIL", "user@example.ua")
    idx3 = crypto.compute_blind_index("sess-2", "EMAIL", "user@example.ua")
    assert idx1 == idx2
    assert idx1 != idx3

    with pytest.raises(VaultCryptoError):
        crypto.decrypt(b"corrupted-token")


def test_sanitized_log_filter_blocks_secrets(caplog: pytest.LogCaptureFixture) -> None:
    test_logger = logging.getLogger("test.sanitized")
    test_logger.handlers.clear()
    test_logger.propagate = True
    log_filter = SanitizedLogFilter()
    test_logger.addFilter(log_filter)

    raw_prompt = "my super secret prompt text"
    raw_api_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"

    with caplog.at_level(logging.INFO, logger="test.sanitized"):
        test_logger.info(
            "Processing prompt=%s key=%s",
            raw_prompt,
            raw_api_key,
            extra={
                "request_id": "req-1",
                "prompt": raw_prompt,
                "content": raw_prompt,
                "messages": [{"role": "user", "content": raw_prompt}],
                "encrypted_value": b"cipher",
            },
        )

    record = caplog.records[0]
    formatted = JsonLogFormatter().format(record)
    assert raw_prompt not in caplog.text
    assert raw_api_key not in caplog.text
    assert raw_prompt not in formatted
    assert raw_api_key not in formatted
    assert "req-1" in formatted
    assert record.__dict__["prompt"] == "[REDACTED]"
    assert record.__dict__["content"] == "[REDACTED]"
    assert record.__dict__["messages"] == "[REDACTED]"
    assert record.__dict__["encrypted_value"] == "[REDACTED]"
