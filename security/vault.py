"""Encryption-at-rest vault for JSON configuration using Fernet (AES-128-CBC + HMAC).

Supports the Confidentiality pillar of the CIA Triad by ensuring stored JSON
configuration is authenticated and encrypted before persisting to disk, while
failing closed on missing keys, invalid keys, or corrupted ciphertext.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import logging
import os
from pathlib import Path
import tempfile
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger("security.vault")

VAULT_KEY_ENV_VAR = "SECURITY_VAULT_KEY"


class VaultError(Exception):
    """Base exception for encrypted vault operations."""


class VaultKeyError(VaultError):
    """Raised when the Fernet encryption key is missing or invalid."""


class VaultDecryptionError(VaultError):
    """Raised when ciphertext is corrupted, tampered, expired, or invalid."""


class VaultSerializationError(VaultError):
    """Raised when configuration data cannot be safely serialized as JSON."""


def _log_vault_event(level: int, event: str, reason: str) -> None:
    """Emit structured JSON log without keys, ciphertext, or config payloads."""
    payload = {"event": event, "reason": reason}
    logger.log(level, json.dumps(payload, separators=(",", ":"), ensure_ascii=True))


def _load_and_validate_key(key: bytes | None, env_var: str) -> bytes:
    """Load a Fernet key from argument or environment variable and validate it."""
    if key is None:
        raw_env = os.environ.get(env_var)
        if not raw_env:
            _log_vault_event(logging.WARNING, "vault_init_failure", "missing_key")
            raise VaultKeyError(
                f"Missing required Fernet key in environment variable '{env_var}'."
            )
        try:
            key_bytes = raw_env.encode("ascii")
        except UnicodeEncodeError as exc:
            _log_vault_event(logging.WARNING, "vault_init_failure", "invalid_key_encoding")
            raise VaultKeyError("Vault key must be valid ASCII base64.") from exc
    else:
        if type(key) is not bytes:
            _log_vault_event(logging.WARNING, "vault_init_failure", "invalid_key_type")
            raise VaultKeyError(
                f"Vault key must be exact bytes, got {type(key).__name__}."
            )
        key_bytes = key

    try:
        # Validate immediately by constructing a Fernet instance.
        Fernet(key_bytes)
    except (ValueError, TypeError) as exc:
        _log_vault_event(logging.WARNING, "vault_init_failure", "invalid_fernet_key")
        raise VaultKeyError("Vault key is not a valid Fernet key.") from exc

    return key_bytes


class ConfigVault:
    """Authenticated encryption-at-rest wrapper around ``cryptography.fernet.Fernet``.

    Fails closed when the key is missing/invalid or when ciphertext is tampered
    or corrupted. Failed decryption calls do not corrupt vault state and never
    prevent subsequent valid operations.
    """

    def __init__(
        self,
        key: bytes | None = None,
        *,
        env_var: str = VAULT_KEY_ENV_VAR,
    ) -> None:
        if type(env_var) is not str or not env_var.strip():
            raise VaultKeyError("env_var must be a non-empty string.")
        validated_key = _load_and_validate_key(key, env_var)
        self._fernet = Fernet(validated_key)

    def __repr__(self) -> str:
        return "ConfigVault(<redacted>)"

    @staticmethod
    def generate_key() -> bytes:
        """Generate a new URL-safe base64-encoded 32-byte Fernet key."""
        return Fernet.generate_key()

    def encrypt_config(self, config: Mapping[str, Any]) -> bytes:
        """Serialize *config* deterministically to JSON and encrypt with Fernet."""
        if not isinstance(config, Mapping):
            _log_vault_event(logging.WARNING, "vault_encrypt_failure", "invalid_config_type")
            raise VaultSerializationError("Configuration must be a mapping.")

        try:
            plaintext = json.dumps(
                config,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            _log_vault_event(logging.WARNING, "vault_encrypt_failure", "serialization_error")
            raise VaultSerializationError(
                "Configuration contains non-JSON-serializable values."
            ) from exc

        token = self._fernet.encrypt(plaintext)
        _log_vault_event(logging.INFO, "vault_encrypt_success", "encrypted")
        return token

    def decrypt_config(
        self,
        token: bytes,
        *,
        ttl: int | None = None,
    ) -> dict[str, Any]:
        """Decrypt and validate a Fernet *token*, returning the JSON object."""
        if type(token) is not bytes or not token:
            _log_vault_event(logging.WARNING, "vault_decrypt_failure", "invalid_token_input")
            raise VaultDecryptionError("Ciphertext token must be non-empty exact bytes.")

        if ttl is not None and (type(ttl) is not int or ttl < 1):
            raise ValueError("ttl must be a positive integer or None.")

        try:
            plaintext = self._fernet.decrypt(token, ttl=ttl)
        except (InvalidToken, ValueError, TypeError) as exc:
            _log_vault_event(
                logging.WARNING,
                "vault_decrypt_failure",
                "invalid_or_corrupted_ciphertext",
            )
            raise VaultDecryptionError(
                "Failed to decrypt configuration: token is invalid, expired, or corrupted."
            ) from exc

        try:
            data = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _log_vault_event(logging.WARNING, "vault_decrypt_failure", "invalid_plaintext_json")
            raise VaultDecryptionError(
                "Decrypted payload is not valid UTF-8 JSON."
            ) from exc

        if type(data) is not dict:
            _log_vault_event(logging.WARNING, "vault_decrypt_failure", "non_object_json")
            raise VaultSerializationError("Decrypted configuration must be a JSON object.")

        _log_vault_event(logging.INFO, "vault_decrypt_success", "decrypted")
        return data

    def save_encrypted(self, path: str | Path, config: Mapping[str, Any]) -> None:
        """Encrypt *config* and atomically write the ciphertext to *path*."""
        target = Path(path)
        token = self.encrypt_config(config)

        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".vault_", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(token)
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                # Best-effort restrictive permissions on platforms supporting POSIX modes.
                pass
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def load_encrypted(self, path: str | Path, *, ttl: int | None = None) -> dict[str, Any]:
        """Read encrypted configuration bytes from *path* and decrypt securely."""
        target = Path(path)
        token = target.read_bytes()
        return self.decrypt_config(token, ttl=ttl)
