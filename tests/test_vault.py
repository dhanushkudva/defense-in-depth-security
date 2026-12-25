"""Tests for ConfigVault (Fernet encryption at rest)."""

from __future__ import annotations

import json
import logging
import math
from pathlib import Path

from cryptography.fernet import Fernet
import pytest

from security.vault import (
    ConfigVault,
    VAULT_KEY_ENV_VAR,
    VaultDecryptionError,
    VaultKeyError,
    VaultSerializationError,
)


def test_encrypt_decrypt_round_trip_and_env_loading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vault loads Fernet key from env var and round-trips JSON config."""
    key = ConfigVault.generate_key()
    monkeypatch.setenv(VAULT_KEY_ENV_VAR, key.decode("ascii"))
    vault = ConfigVault()

    config = {
        "required_roles": ["admin", "secops"],
        "protected_actions": ["delete_user"],
        "failure_threshold": 3,
        "cooldown_seconds": 30.0,
    }
    token = vault.encrypt_config(config)

    assert isinstance(token, bytes)
    assert b"delete_user" not in token
    assert vault.decrypt_config(token) == config
    assert "ConfigVault(<redacted>)" in repr(vault)


def test_save_and_load_encrypted_file_round_trip(tmp_path: Path) -> None:
    """Vault encrypts before writing to disk and decrypts cleanly on load."""
    vault = ConfigVault(key=ConfigVault.generate_key())
    target = tmp_path / "policy.enc"
    config = {"service": "dbert", "roles": ["admin"], "enabled": True}

    vault.save_encrypted(target, config)
    raw_disk = target.read_bytes()
    assert b"dbert" not in raw_disk
    assert vault.load_encrypted(target) == config


def test_missing_and_invalid_keys_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing, blank, non-bytes, non-ASCII, or malformed Fernet keys raise VaultKeyError."""
    monkeypatch.delenv(VAULT_KEY_ENV_VAR, raising=False)
    with pytest.raises(VaultKeyError, match="Missing"):
        ConfigVault()

    monkeypatch.setenv(VAULT_KEY_ENV_VAR, "")
    with pytest.raises(VaultKeyError, match="Missing"):
        ConfigVault()

    monkeypatch.setenv(VAULT_KEY_ENV_VAR, "not-a-valid-fernet-key")
    with pytest.raises(VaultKeyError, match="valid Fernet"):
        ConfigVault()

    monkeypatch.setenv(VAULT_KEY_ENV_VAR, "ünicöde-key")
    with pytest.raises(VaultKeyError, match="ASCII"):
        ConfigVault()

    for bad_key in ("str-key", bytearray(ConfigVault.generate_key()), b"short"):
        with pytest.raises(VaultKeyError):
            ConfigVault(key=bad_key)  # type: ignore[arg-type]


def test_corrupted_tampered_wrong_key_and_recovery(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Corrupted ciphertext, wrong key, and recovery do not break vault or leak secrets."""
    caplog.set_level(logging.INFO, logger="security.vault")
    key_a = ConfigVault.generate_key()
    key_b = ConfigVault.generate_key()
    vault_a = ConfigVault(key=key_a)
    vault_b = ConfigVault(key=key_b)

    secret_value = "internal-policy-marker-value"
    token = vault_a.encrypt_config({"marker": secret_value})

    # Tampered ciphertext (flip a byte in the body).
    tampered = token[:-4] + bytes([token[-4] ^ 0x01]) + token[-3:]
    with pytest.raises(VaultDecryptionError):
        vault_a.decrypt_config(tampered)

    # Wrong key fails closed.
    with pytest.raises(VaultDecryptionError):
        vault_b.decrypt_config(token)

    # Empty or wrong-type tokens fail closed.
    with pytest.raises(VaultDecryptionError):
        vault_a.decrypt_config(b"")
    with pytest.raises(VaultDecryptionError):
        vault_a.decrypt_config("not-bytes")  # type: ignore[arg-type]

    # Recovery: vault still works cleanly for subsequent valid operations.
    assert vault_a.decrypt_config(token) == {"marker": secret_value}

    # Verify audit logs never contain keys, tokens, or raw payloads.
    log_text = caplog.text
    assert key_a.decode("ascii") not in log_text
    assert key_b.decode("ascii") not in log_text
    assert token.decode("ascii") not in log_text
    assert secret_value not in log_text
    for record in caplog.records:
        parsed = json.loads(record.getMessage())
        assert "event" in parsed
        assert "reason" in parsed


def test_rejects_non_json_or_non_object_payloads() -> None:
    """Non-mapping, NaN, and non-object decrypted JSON raise VaultSerializationError."""
    key = ConfigVault.generate_key()
    vault = ConfigVault(key=key)

    with pytest.raises(VaultSerializationError):
        vault.encrypt_config(["not-a-mapping"])  # type: ignore[arg-type]

    with pytest.raises(VaultSerializationError):
        vault.encrypt_config({"bad": math.nan})

    # Encrypt a JSON list directly with Fernet to ensure non-object root is rejected.
    raw_list_token = Fernet(key).encrypt(b"[1,2,3]")
    with pytest.raises(VaultSerializationError):
        vault.decrypt_config(raw_list_token)

    # Encrypt invalid UTF-8 bytes to ensure clean failure.
    bad_utf8_token = Fernet(key).encrypt(b"\xff\xfe")
    with pytest.raises(VaultDecryptionError):
        vault.decrypt_config(bad_utf8_token)
