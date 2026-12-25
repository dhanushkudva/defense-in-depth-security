"""HMAC-SHA256 signing and constant-time integrity verification for JSON payloads.

Supports the Integrity pillar of the CIA Triad by canonically serializing JSON
data, signing with a dedicated secret key loaded from a separate environment
variable, and verifying signatures using ``hmac.compare_digest()``.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import hmac
import json
import logging
import os
import re
from typing import Any

logger = logging.getLogger("security.signer")

SIGNER_KEY_ENV_VAR = "SECURITY_SIGNER_KEY"
MIN_SIGNER_KEY_BYTES = 32
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class SignerError(Exception):
    """Base exception for HMAC signing and verification errors."""


class SignerKeyError(SignerError):
    """Raised when the HMAC signing key is missing or invalid."""


class SignerSerializationError(SignerError):
    """Raised when a payload cannot be serialized deterministically as JSON."""


def _log_signer_event(level: int, event: str, reason: str) -> None:
    """Emit structured JSON log without keys, signatures, or raw payloads."""
    payload = {"event": event, "algorithm": "hmac-sha256", "reason": reason}
    logger.log(level, json.dumps(payload, separators=(",", ":"), ensure_ascii=True))


def _load_and_validate_signer_key(key: bytes | None, env_var: str) -> bytes:
    """Load and validate an exact immutable HMAC key (>= 32 bytes)."""
    if key is None:
        raw_env = os.environ.get(env_var)
        if raw_env is None or not raw_env:
            _log_signer_event(logging.WARNING, "signer_init_failure", "missing_key")
            raise SignerKeyError(
                f"Missing required HMAC key in environment variable '{env_var}'."
            )
        try:
            key_bytes = raw_env.encode("utf-8")
        except UnicodeEncodeError as exc:
            _log_signer_event(logging.WARNING, "signer_init_failure", "invalid_key_encoding")
            raise SignerKeyError("HMAC signing key must be valid UTF-8.") from exc
    else:
        if type(key) is not bytes:
            _log_signer_event(logging.WARNING, "signer_init_failure", "invalid_key_type")
            raise SignerKeyError(
                f"HMAC signing key must be exact bytes, got {type(key).__name__}."
            )
        key_bytes = key

    if len(key_bytes) < MIN_SIGNER_KEY_BYTES:
        _log_signer_event(logging.WARNING, "signer_init_failure", "key_too_short")
        raise SignerKeyError(
            f"HMAC signing key must be at least {MIN_SIGNER_KEY_BYTES} bytes long."
        )

    return key_bytes


def canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize *payload* into deterministic UTF-8 JSON bytes for signing."""
    if not isinstance(payload, Mapping):
        raise SignerSerializationError("Payload must be a mapping.")

    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SignerSerializationError(
            "Payload contains non-JSON-serializable values."
        ) from exc


class PayloadSigner:
    """HMAC-SHA256 signer and verifier for deterministic JSON payloads.

    Uses a dedicated secret key separate from ``SECURITY_VAULT_KEY`` and
    ``SECURITY_LOG_HMAC_KEY``. Failed verifications return ``False`` safely
    without raising unhandled errors or disrupting subsequent operations.
    """

    def __init__(
        self,
        key: bytes | None = None,
        *,
        env_var: str = SIGNER_KEY_ENV_VAR,
    ) -> None:
        if type(env_var) is not str or not env_var.strip():
            raise SignerKeyError("env_var must be a non-empty string.")
        self._key = _load_and_validate_signer_key(key, env_var)

    def __repr__(self) -> str:
        return "PayloadSigner(<redacted>)"

    def sign(self, payload: Mapping[str, Any]) -> str:
        """Return a lowercase hex HMAC-SHA256 signature for *payload*."""
        try:
            canonical = canonical_json_bytes(payload)
        except SignerSerializationError:
            _log_signer_event(logging.WARNING, "payload_sign_failure", "invalid_payload")
            raise

        signature = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        _log_signer_event(logging.INFO, "payload_sign_success", "signed")
        return signature

    def verify(self, payload: Mapping[str, Any], signature: str) -> bool:
        """Verify *signature* against *payload* in constant time.

        Returns ``False`` on invalid signature formats, non-serializable
        payloads, tampered data, or wrong keys without crashing the caller.
        """
        if type(signature) is not str or not _HEX_SHA256_RE.fullmatch(signature):
            _log_signer_event(
                logging.WARNING,
                "payload_verify_failure",
                "invalid_signature_format",
            )
            return False

        try:
            canonical = canonical_json_bytes(payload)
        except SignerSerializationError:
            _log_signer_event(
                logging.WARNING,
                "payload_verify_failure",
                "invalid_payload",
            )
            return False

        expected = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, signature):
            _log_signer_event(logging.INFO, "payload_verify_success", "verified")
            return True

        _log_signer_event(
            logging.WARNING,
            "payload_verify_failure",
            "signature_mismatch",
        )
        return False
