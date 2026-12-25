"""Tests for PayloadSigner (deterministic JSON + HMAC-SHA256 integrity)."""

from __future__ import annotations

import json
import logging
import math
import secrets

import pytest

from security.signer import (
    PayloadSigner,
    SIGNER_KEY_ENV_VAR,
    SignerKeyError,
    SignerSerializationError,
    canonical_json_bytes,
)


def _new_key() -> bytes:
    return secrets.token_bytes(32)


def test_sign_verify_deterministic_key_order_and_env_loading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reordered dict keys produce identical signatures; loads key from env var."""
    key_str = secrets.token_urlsafe(32)
    monkeypatch.setenv(SIGNER_KEY_ENV_VAR, key_str)
    signer = PayloadSigner()

    payload_a = {"role": "admin", "action": "delete_user", "meta": {"b": 2, "a": 1}}
    payload_b = {"meta": {"a": 1, "b": 2}, "action": "delete_user", "role": "admin"}

    assert canonical_json_bytes(payload_a) == canonical_json_bytes(payload_b)
    sig = signer.sign(payload_a)
    assert len(sig) == 64
    assert signer.verify(payload_b, sig) is True
    assert "PayloadSigner(<redacted>)" in repr(signer)


def test_modified_payload_wrong_key_and_malformed_signature() -> None:
    """Tampered payloads, wrong keys, and malformed signatures return False."""
    signer_a = PayloadSigner(key=_new_key())
    signer_b = PayloadSigner(key=_new_key())

    payload = {"action": "delete_user", "role": "admin"}
    sig = signer_a.sign(payload)

    # Modified payload.
    assert signer_a.verify({**payload, "role": "viewer"}, sig) is False

    # Incorrect key.
    assert signer_b.verify(payload, sig) is False

    # Uppercase, truncated, non-hex, or non-string signatures fail closed.
    assert signer_a.verify(payload, sig.upper()) is False
    assert signer_a.verify(payload, sig[:-1]) is False
    assert signer_a.verify(payload, "z" * 64) is False
    assert signer_a.verify(payload, 12345) is False  # type: ignore[arg-type]

    # Unserializable payload during verify returns False without crashing.
    assert signer_a.verify({"bad": math.nan}, sig) is False


def test_missing_and_invalid_signer_keys_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing, short, mutable, or wrong-type HMAC keys raise SignerKeyError."""
    monkeypatch.delenv(SIGNER_KEY_ENV_VAR, raising=False)
    with pytest.raises(SignerKeyError, match="Missing"):
        PayloadSigner()

    monkeypatch.setenv(SIGNER_KEY_ENV_VAR, "too-short")
    with pytest.raises(SignerKeyError, match="32 bytes"):
        PayloadSigner()

    for bad_key in ("a" * 32, bytearray(b"a" * 32), b"short"):
        with pytest.raises(SignerKeyError):
            PayloadSigner(key=bad_key)  # type: ignore[arg-type]


def test_recovery_after_failed_verification_and_safe_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Failed verification does not break signer or leak keys, signatures, or payloads."""
    caplog.set_level(logging.INFO, logger="security.signer")
    key = _new_key()
    signer = PayloadSigner(key=key)

    sensitive_marker = "private-claim-value"
    payload = {"action": "rotate_keys", "marker": sensitive_marker}
    sig = signer.sign(payload)

    assert signer.verify({"action": "rotate_keys", "marker": "tampered"}, sig) is False
    assert signer.verify(payload, "0" * 64) is False
    # Subsequent valid operations continue to succeed cleanly.
    assert signer.verify(payload, sig) is True

    log_text = caplog.text
    assert key.hex() not in log_text
    assert sig not in log_text
    assert sensitive_marker not in log_text
    for record in caplog.records:
        parsed = json.loads(record.getMessage())
        assert parsed["algorithm"] == "hmac-sha256"
        assert "event" in parsed
        assert "reason" in parsed


def test_sign_rejects_invalid_payloads() -> None:
    """sign() raises SignerSerializationError for non-mappings or NaN/Inf."""
    signer = PayloadSigner(key=_new_key())

    with pytest.raises(SignerSerializationError):
        signer.sign(["bad"])  # type: ignore[arg-type]

    with pytest.raises(SignerSerializationError):
        signer.sign({"bad": math.inf})
