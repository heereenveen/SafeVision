"""Cryptographic helpers for Vault encryption and HMAC blind indexing."""

import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken


class VaultCryptoError(Exception):
    """Raised when Vault cryptographic operations fail without exposing plaintext."""


class VaultCrypto:
    """Provides Fernet symmetric encryption and deterministic HMAC-SHA256 blind indexes."""

    _CASE_FOLD_TYPES = frozenset({"EMAIL", "ORGANIZATION"})

    def __init__(self, encryption_key: str | bytes, hmac_key: str | bytes) -> None:
        enc_bytes = (
            encryption_key.encode("utf-8") if isinstance(encryption_key, str) else encryption_key
        )
        hmac_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
        if len(hmac_bytes) < 32:
            raise VaultCryptoError("HMAC key must be at least 32 bytes")
        try:
            self._fernet = Fernet(enc_bytes)
        except Exception as exc:
            raise VaultCryptoError("Invalid Fernet encryption key") from exc
        self._hmac_key = hmac_bytes

    @classmethod
    def normalize_entity(cls, entity_type: str, value: str) -> str:
        """Normalize an entity value before HMAC blind index computation."""
        stripped = value.strip()
        if entity_type.upper() in cls._CASE_FOLD_TYPES:
            return stripped.casefold()
        return stripped

    def compute_blind_index(self, session_id: str, entity_type: str, value: str) -> str:
        """Compute a session-scoped HMAC-SHA256 blind index without storing plaintext."""
        normalized = self.normalize_entity(entity_type, value)
        payload = f"{session_id}:{entity_type.upper()}:{normalized}".encode()
        return hmac.new(self._hmac_key, payload, hashlib.sha256).hexdigest()

    def encrypt(self, plaintext: str) -> bytes:
        """Encrypt a sensitive string value using Fernet."""
        try:
            return self._fernet.encrypt(plaintext.encode("utf-8"))
        except Exception as exc:
            raise VaultCryptoError("Failed to encrypt value") from exc

    def decrypt(self, token: bytes) -> str:
        """Decrypt a Fernet token back to plaintext."""
        try:
            return self._fernet.decrypt(token).decode("utf-8")
        except (InvalidToken, Exception) as exc:
            raise VaultCryptoError("Failed to decrypt Vault token") from exc
