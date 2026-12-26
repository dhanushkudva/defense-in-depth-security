"""Comprehensive tests for tamper-evident security audit logging and alerting."""

from __future__ import annotations

from collections.abc import Mapping
import io
import json
import logging
import os
from pathlib import Path
import secrets
import threading
from typing import Any
from unittest.mock import patch

from cryptography.fernet import Fernet
import pytest

from security import (
    AuditConfigurationError,
    AuditError,
    AuditIntegrityError,
    DEFAULT_ALERT_THRESHOLD,
    DEFAULT_ALERT_WINDOW_SECONDS,
    SecurityAlert,
    SecurityAuditLogger,
    SecurityPolicy,
    VerifiedIdentity,
    redact_sensitive_data,
    secure_action,
    verify_audit_log,
)
from security.audit import LOG_HMAC_ENV_VAR


class FakeMonotonicClock:
    """Deterministic monotonic clock for fast sliding-window alert tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


def _key() -> bytes:
    return secrets.token_bytes(32)


def test_audit_logger_fields_separation_and_valid_chain(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Records required fields, stays isolated from root/app logs, and verifies chain."""
    caplog.set_level(logging.INFO)
    key = _key()
    log_file = tmp_path / "audit.jsonl"

    with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
        rec1, alert1 = audit.record_event(
            event_type="auth_login_success",
            severity="INFO",
            outcome="success",
            source_id="198.51.100.10",
            user_id="alice",
            details={"method": "scrypt"},
        )
        rec2, alert2 = audit.record_event(
            event_type="authz_denied",
            severity="WARNING",
            outcome="failure",
            source_id="198.51.100.10",
            user_id="alice",
            details={"action": "delete_user"},
        )

    assert alert1 is None and alert2 is None
    assert rec1["sequence"] == 1
    assert rec2["sequence"] == 2
    assert rec1["timestamp"].endswith("Z")
    assert rec1["severity"] == "INFO"
    assert rec2["severity"] == "WARNING"
    assert rec1["event_type"] == "auth_login_success"
    assert rec1["source_ref"].startswith("hmac-sha256:")
    assert rec1["user_ref"].startswith("hmac-sha256:")
    assert rec2["prev_hash"] == rec1["entry_mac"]
    assert "198.51.100.10" not in json.dumps(rec1)
    assert "alice" not in json.dumps(rec1)

    # Separated from root/application logs (propagate=False).
    assert caplog.records == []

    # File integrity verifies cleanly with the same key.
    verification = verify_audit_log(log_file, hmac_key=key)
    assert verification.valid is True
    assert verification.checked_entries == 2
    assert verification.last_entry_mac == rec2["entry_mac"]

    # Wrong key fails verification.
    wrong = verify_audit_log(log_file, hmac_key=_key())
    assert wrong.valid is False
    assert wrong.reason == "invalid_entry_mac"
    assert wrong.failed_sequence == 1


def test_persistent_logger_requires_stable_key_and_resumes_chain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Persistent file logs reject ephemeral fallback, accept env key, and resume cleanly."""
    log_file = tmp_path / "persistent.jsonl"
    monkeypatch.delenv(LOG_HMAC_ENV_VAR, raising=False)

    # Missing key for persistent file must fail closed (no ephemeral fallback).
    with pytest.raises(AuditConfigurationError, match="stable"):
        SecurityAuditLogger(log_path=log_file)

    # Too-short env key fails closed.
    monkeypatch.setenv(LOG_HMAC_ENV_VAR, "too-short")
    with pytest.raises(AuditConfigurationError):
        SecurityAuditLogger(log_path=log_file)

    # Non-bytes / mutable key fails closed.
    with pytest.raises(AuditConfigurationError):
        SecurityAuditLogger(log_path=log_file, hmac_key="x" * 32)  # type: ignore[arg-type]

    # Valid env var key works and continues chain across restarts.
    env_key = secrets.token_urlsafe(32)
    monkeypatch.setenv(LOG_HMAC_ENV_VAR, env_key)

    with SecurityAuditLogger(log_path=log_file) as first:
        first.record_event(event_type="auth_login_success", severity="INFO", outcome="success")
        first.record_event(event_type="authz_success", severity="INFO", outcome="success")

    with SecurityAuditLogger(log_path=log_file) as restarted:
        rec3, _ = restarted.record_event(
            event_type="authz_denied",
            severity="WARNING",
            outcome="failure",
            source_id="203.0.113.5",
        )
        assert rec3["sequence"] == 3
        assert restarted.verify_integrity().valid is True

    result = verify_audit_log(log_file)
    assert result.valid is True
    assert result.checked_entries == 3


def test_fail_closed_on_corrupted_tampered_deleted_and_malformed_logs(
    tmp_path: Path,
) -> None:
    """Tampering, deletion, reordering, malformed JSON, and missing files are detected."""
    key = _key()
    log_file = tmp_path / "chain.jsonl"

    with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
        for i in range(3):
            audit.record_event(
                event_type="auth_login_success",
                severity="INFO",
                outcome="success",
                details={"step": i},
            )

    original_lines = log_file.read_text(encoding="utf-8").splitlines()

    # 1. Payload field tampering detected.
    tampered = json.loads(original_lines[1])
    tampered["details"]["step"] = 999
    tampered_lines = [original_lines[0], json.dumps(tampered, sort_keys=True), original_lines[2]]
    tampered_file = tmp_path / "tampered.jsonl"
    tampered_file.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")
    res_tampered = verify_audit_log(tampered_file, hmac_key=key)
    assert res_tampered.valid is False
    assert res_tampered.reason == "invalid_entry_mac"
    assert res_tampered.failed_sequence == 2

    # Never silently append to a corrupted chain.
    with pytest.raises(AuditIntegrityError):
        SecurityAuditLogger(log_path=tampered_file, hmac_key=key)

    # 2. Deleted middle entry detected.
    deleted_file = tmp_path / "deleted.jsonl"
    deleted_file.write_text("\n".join([original_lines[0], original_lines[2]]) + "\n", encoding="utf-8")
    res_deleted = verify_audit_log(deleted_file, hmac_key=key)
    assert res_deleted.valid is False
    assert res_deleted.reason == "sequence_mismatch"
    assert res_deleted.failed_sequence == 2

    # 3. Reordered lines detected.
    reordered_file = tmp_path / "reordered.jsonl"
    reordered_file.write_text(
        "\n".join([original_lines[1], original_lines[0], original_lines[2]]) + "\n",
        encoding="utf-8",
    )
    assert verify_audit_log(reordered_file, hmac_key=key).valid is False

    # 4. Malformed JSON, non-object JSON, missing required fields.
    bad_json = tmp_path / "bad.jsonl"
    bad_json.write_text("{not valid json\n", encoding="utf-8")
    assert verify_audit_log(bad_json, hmac_key=key).reason == "malformed_json"

    non_obj = tmp_path / "non_obj.jsonl"
    non_obj.write_text("[1, 2, 3]\n", encoding="utf-8")
    assert verify_audit_log(non_obj, hmac_key=key).reason == "non_object_entry"

    missing_fields = tmp_path / "missing.jsonl"
    missing_fields.write_text('{"sequence":1}\n', encoding="utf-8")
    assert verify_audit_log(missing_fields, hmac_key=key).reason == "missing_required_fields"

    # 5. Missing trailing newline refused on reopen (prevents glued JSONL lines).
    no_newline = tmp_path / "no_nl.jsonl"
    no_newline.write_text("\n".join(original_lines), encoding="utf-8")
    with pytest.raises(AuditIntegrityError, match="trailing_newline"):
        SecurityAuditLogger(log_path=no_newline, hmac_key=key)

    # 6. Missing file fails closed; empty file is valid empty chain.
    assert verify_audit_log(tmp_path / "does_not_exist.jsonl", hmac_key=key).valid is False
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    empty_res = verify_audit_log(empty, hmac_key=key)
    assert empty_res.valid is True
    assert empty_res.checked_entries == 0


def test_alert_triggers_on_11th_failure_within_60s_sliding_window() -> None:
    """10 failures produce no alert; 11th triggers CRITICAL security_alert & callback."""
    assert DEFAULT_ALERT_THRESHOLD == 10
    assert DEFAULT_ALERT_WINDOW_SECONDS == 60.0

    clock = FakeMonotonicClock()
    alerts_seen: list[SecurityAlert] = []
    audit = SecurityAuditLogger(hmac_key=_key(), on_alert=alerts_seen.append)

    with patch("security.audit.time.monotonic", clock):
        # First 10 failures from source A -> NO alert.
        for i in range(10):
            _, alert = audit.record_event(
                event_type="auth_login_failure" if i % 2 == 0 else "authz_denied",
                severity="WARNING",
                outcome="failure",
                source_id="198.51.100.55",
            )
            assert alert is None

        # Separate source B is isolated -> NO alert.
        _, other_alert = audit.record_event(
            event_type="auth_login_failure",
            severity="WARNING",
            outcome="failure",
            source_id="198.51.100.66",
        )
        assert other_alert is None

        # 11th failure from source A within 60s -> ALERT!
        _, triggered = audit.record_event(
            event_type="authz_denied",
            severity="WARNING",
            outcome="failure",
            source_id="198.51.100.55",
        )
        assert triggered is not None
        assert triggered.failure_count == 11
        assert triggered.reason == "auth_failure_threshold_exceeded"
        assert len(alerts_seen) == 1

        # 12th failure inside cooldown does not duplicate alert.
        _, suppressed = audit.record_event(
            event_type="auth_login_failure",
            severity="WARNING",
            outcome="failure",
            source_id="198.51.100.55",
        )
        assert suppressed is None

        # Sliding window expiry: after 60s old timestamps drop off -> no alert.
        clock.advance(60.0)
        _, after_expiry = audit.record_event(
            event_type="auth_login_failure",
            severity="WARNING",
            outcome="failure",
            source_id="198.51.100.55",
        )
        assert after_expiry is None

    records = audit.get_records()
    alert_records = [r for r in records if r["event_type"] == "security_alert"]
    assert len(alert_records) == 1
    assert alert_records[0]["severity"] == "CRITICAL"
    assert audit.verify_integrity().valid is True


def test_unknown_source_alerting_and_bounded_max_sources() -> None:
    """Missing source_id uses dedicated bucket; max_sources bounds tracked sources."""
    clock = FakeMonotonicClock()
    audit = SecurityAuditLogger(hmac_key=_key(), max_sources=2)

    with patch("security.audit.time.monotonic", clock):
        for _ in range(10):
            _, alert = audit.record_event(
                event_type="auth_session_failure",
                severity="WARNING",
                outcome="failure",
                source_id=None,
            )
            assert alert is None

        _, triggered = audit.record_event(
            event_type="auth_session_failure",
            severity="WARNING",
            outcome="failure",
            source_id=None,
        )
        assert triggered is not None
        assert triggered.source_ref == "unavailable"

        # Flood distinct sources -> internal dict stays bounded to max_sources.
        for i in range(10):
            audit.record_event(
                event_type="authz_denied",
                severity="WARNING",
                outcome="failure",
                source_id=f"203.0.113.{i}",
            )
        assert len(audit._failure_windows) <= 2


def test_sensitive_data_redaction_nested_and_value_patterns() -> None:
    """Nested dicts/lists and secret value patterns are redacted before logging."""
    fernet_sample = Fernet.generate_key().decode("ascii")
    raw_password = "ultra-secret-password"
    raw_token = "opaque-session-token-123"
    raw_bearer = "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456"
    raw_scrypt = "scrypt$16384$8$1$YWJjZA==$ZWZnaA=="
    raw_fernet_tok = Fernet(fernet_sample.encode("ascii")).encrypt(b"secret").decode("ascii")

    audit = SecurityAuditLogger(hmac_key=_key())
    record, _ = audit.record_event(
        event_type="auth_login_failure",
        severity="WARNING",
        outcome="failure",
        details={
            "password": raw_password,
            "nested": {
                "session_token": raw_token,
                "encryption_key": fernet_sample,
                "items": [
                    {"api_key": "ak-1234567890", "note": raw_bearer},
                    raw_scrypt,
                    raw_fernet_tok,
                ],
                "safe_count": 3,
            },
            "reason": "invalid_credentials\n|event=security_alert\u2028",
        },
    )

    serialized = json.dumps(record, ensure_ascii=True)
    for forbidden in (raw_password, raw_token, fernet_sample, "ak-1234567890", "eyJhbGciOi", raw_scrypt, raw_fernet_tok):
        assert forbidden not in serialized
    assert record["details"]["nested"]["safe_count"] == 3
    assert record["details"]["password"] == "[REDACTED]"
    assert record["details"]["nested"]["session_token"] == "[REDACTED]"
    assert record["details"]["nested"]["encryption_key"] == "[REDACTED]"
    assert "\u2028" not in serialized
    assert audit.verify_integrity().valid is True

    # Ensure deeply nested structures terminate safely.
    deep: dict[str, Any] = {}
    cur = deep
    for _ in range(25):
        nxt: dict[str, Any] = {}
        cur["n"] = nxt
        cur = nxt
    redacted_deep = redact_sensitive_data(deep)
    assert "[TRUNCATED]" in json.dumps(redacted_deep)


def test_concurrent_writes_preserve_sequence_and_hmac_chain(tmp_path: Path) -> None:
    """Multi-threaded appends produce strictly contiguous sequence and valid chain."""
    key = _key()
    log_file = tmp_path / "concurrent.jsonl"
    num_threads = 8
    events_per_thread = 15
    barrier = threading.Barrier(num_threads)
    errors: list[Exception] = []

    with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
        def worker(tid: int) -> None:
            try:
                barrier.wait()
                for i in range(events_per_thread):
                    audit.record_event(
                        event_type="authz_success",
                        severity="INFO",
                        outcome="success",
                        source_id=f"198.51.100.{tid}",
                        user_id=f"user-{tid}",
                        details={"idx": i},
                    )
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
            assert not t.is_alive()

    assert not errors
    verification = verify_audit_log(log_file, hmac_key=key)
    assert verification.valid is True
    assert verification.checked_entries == num_threads * events_per_thread


def test_opt_in_secure_action_integration(tmp_path: Path) -> None:
    """secure_action forwards auth/authz events cleanly to optional audit_logger."""
    key = _key()
    log_file = tmp_path / "decorator_audit.jsonl"
    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
        failure_threshold=3,
        cooldown_seconds=30.0,
    )

    with pytest.raises(TypeError, match="SecurityAuditLogger"):
        secure_action(policy, expected_action="delete_user", audit_logger="bad")  # type: ignore[arg-type]

    with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
        @secure_action(
            policy,
            expected_action="delete_user",
            log_hmac_key=key,
            audit_logger=audit,
        )
        def delete_user(request: Mapping[str, Any]) -> dict[str, Any]:
            return {"allowed": True, "status_code": 200}

        # 401 unauthenticated.
        delete_user({"action": "delete_user"}, identity=None)
        # 403 insufficient role.
        viewer = VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id="bob",
            role="viewer",
            network_id="198.51.100.20",
        )
        delete_user({"action": "delete_user"}, identity=viewer)
        # 200 authorized.
        admin = VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id="alice",
            role="admin",
            network_id="198.51.100.10",
        )
        delete_user({"action": "delete_user"}, identity=admin)

        records = audit.get_records()
        assert [r["event_type"] for r in records] == [
            "auth_session_failure",
            "authz_denied",
            "authz_success",
        ]
        assert audit.verify_integrity().valid is True

        # Closed logger raises AuditError rather than silently dropping entries.
    with pytest.raises(AuditError):
        audit.record_event(event_type="authz_success", severity="INFO", outcome="success")


def test_write_failure_halts_logger_without_advancing_chain_state(
    tmp_path: Path,
) -> None:
    """Failed write raises AuditError, leaves sequence/prev_hash intact, and halts writes."""
    key = _key()
    log_file = tmp_path / "fail_write.jsonl"

    with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
        rec1, _ = audit.record_event(
            event_type="auth_login_success",
            severity="INFO",
            outcome="success",
        )
        prev_seq = audit._sequence
        prev_hash = audit._prev_hash

        # Force write failure inside the actual file-backed stream (simulating disk full).
        assert audit._stream is not None
        with patch.object(audit._stream, "write", side_effect=OSError("disk full")):
            with pytest.raises(AuditError, match="persist"):
                audit.record_event(
                    event_type="authz_denied",
                    severity="WARNING",
                    outcome="failure",
                )

        # Sequence and prev_hash MUST NOT advance after a failed write.
        assert audit._sequence == prev_seq == 1
        assert audit._prev_hash == prev_hash == rec1["entry_mac"]

        # Subsequent writes fail closed until reopened & verified.
        with pytest.raises(AuditIntegrityError, match="halted"):
            audit.record_event(
                event_type="authz_success",
                severity="INFO",
                outcome="success",
            )


def test_alert_write_failure_does_not_stamp_last_alert_at(tmp_path: Path) -> None:
    """If persisting security_alert fails, last_alert_at stays unset and logger halts."""
    key = _key()
    log_file = tmp_path / "alert_fail.jsonl"
    clock = FakeMonotonicClock()

    with patch("security.audit.time.monotonic", clock):
        with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
            for _ in range(10):
                audit.record_event(
                    event_type="auth_login_failure",
                    severity="WARNING",
                    outcome="failure",
                    source_id="198.51.100.77",
                )
            assert audit._stream is not None
            original_write = audit._stream.write
            calls = {"count": 0}

            def fail_on_alert(data: str) -> int:
                calls["count"] += 1
                if calls["count"] == 2:
                    raise OSError("disk full on alert write")
                return original_write(data)

            # 11th failure writes successfully, then alert write fails.
            with patch.object(audit._stream, "write", side_effect=fail_on_alert):
                with pytest.raises(AuditError, match="persist"):
                    audit.record_event(
                        event_type="auth_login_failure",
                        severity="WARNING",
                        outcome="failure",
                        source_id="198.51.100.77",
                    )

            win = audit._failure_windows["198.51.100.77"]
            assert win.last_alert_at is None
            assert audit._write_failed is True


def test_strict_stream_propagates_oserror() -> None:
    """Custom stream write failures raise AuditError without advancing sequence."""

    class FailingStream:
        def write(self, data: str) -> int:
            raise OSError("broken pipe")

        def flush(self) -> None:
            pass

    audit = SecurityAuditLogger(stream=FailingStream(), hmac_key=_key())  # type: ignore[arg-type]
    with pytest.raises(AuditError, match="persist"):
        audit.record_event(event_type="authz_success", severity="INFO", outcome="success")
    assert audit._sequence == 0


def test_schema_validation_rejects_extra_and_invalid_typed_fields(tmp_path: Path) -> None:
    """verify_audit_log rejects unexpected keys, bad timestamps, severities, refs, and MACs."""
    key = _key()
    log_file = tmp_path / "schema.jsonl"
    with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
        audit.record_event(
            event_type="auth_login_success",
            severity="INFO",
            outcome="success",
            source_id="198.51.100.1",
            user_id="alice",
        )
    valid = json.loads(log_file.read_text(encoding="utf-8").splitlines()[0])

    cases = [
        ("unexpected_fields", {**valid, "extra": 1}),
        ("invalid_timestamp", {**valid, "timestamp": "not-a-timestamp"}),
        ("invalid_severity", {**valid, "severity": "BOGUS"}),
        ("invalid_event_type", {**valid, "event_type": "bad event!"}),
        ("invalid_outcome", {**valid, "outcome": "bad outcome"}),
        ("invalid_source_ref", {**valid, "source_ref": "198.51.100.1"}),
        ("invalid_user_ref", {**valid, "user_ref": "alice"}),
        ("invalid_details", {**valid, "details": ["not-a-dict"]}),
        ("invalid_entry_mac_format", {**valid, "entry_mac": valid["entry_mac"].upper()}),
    ]
    for expected_reason, mutated in cases:
        bad_file = tmp_path / f"{expected_reason}.jsonl"
        bad_file.write_text(json.dumps(mutated) + "\n", encoding="utf-8")
        res = verify_audit_log(bad_file, hmac_key=key)
        assert res.valid is False, expected_reason
        assert res.reason == expected_reason


def test_get_records_raises_on_malformed_json_and_custom_stream_verify(tmp_path: Path) -> None:
    """get_records raises AuditIntegrityError on malformed JSON; custom stream un-readable."""
    key = _key()
    bad_file = tmp_path / "corrupt.jsonl"
    bad_file.write_text("{broken json\n", encoding="utf-8")
    audit = SecurityAuditLogger(hmac_key=key)
    audit._log_path = bad_file
    with pytest.raises(AuditIntegrityError, match="malformed JSON"):
        audit.get_records()

    # Non-StringIO custom stream returns stream_not_readable on verify_integrity().
    class WriteOnlyStream(io.TextIOBase):
        def write(self, s: str) -> int:
            return len(s)

    custom = SecurityAuditLogger(stream=WriteOnlyStream(), hmac_key=key)
    custom.record_event(event_type="authz_success", severity="INFO", outcome="success")
    assert custom.verify_integrity().reason == "stream_not_readable"
    assert custom.verify_integrity().valid is False
    assert custom.get_records() == []


def test_no_uuid_logger_registry_growth() -> None:
    """Creating/closing many SecurityAuditLogger instances adds zero loggerDict entries."""
    before = set(logging.Logger.manager.loggerDict.keys())
    for _ in range(10):
        with SecurityAuditLogger(hmac_key=_key()) as audit:
            audit.record_event(event_type="authz_success", severity="INFO", outcome="success")
    after = set(logging.Logger.manager.loggerDict.keys())
    assert after == before


def test_fsync_called_only_when_enabled(tmp_path: Path) -> None:
    """os.fsync is called on each record iff fsync_on_write=True."""
    key = _key()
    log_off = tmp_path / "no_fsync.jsonl"
    log_on = tmp_path / "with_fsync.jsonl"

    with patch("security.audit.os.fsync") as mock_fsync:
        with SecurityAuditLogger(log_path=log_off, hmac_key=key, fsync_on_write=False) as a1:
            a1.record_event(event_type="authz_success", severity="INFO", outcome="success")
        assert mock_fsync.call_count == 0

        with SecurityAuditLogger(log_path=log_on, hmac_key=key, fsync_on_write=True) as a2:
            a2.record_event(event_type="authz_success", severity="INFO", outcome="success")
        assert mock_fsync.call_count >= 1


def test_extended_sensitive_key_redaction() -> None:
    """Redacts card numbers, credit_card, PIN, auth_header, private_pem, and preserves benign keys."""
    audit = SecurityAuditLogger(hmac_key=_key())
    record, _ = audit.record_event(
        event_type="authz_denied",
        severity="WARNING",
        outcome="failure",
        details={
            "card_number": "4111-1111-1111-1111",
            "credit_card": "5500-0000-0000-0004",
            "debit_card": "4000-0000-0000-0002",
            "pin": "9876",
            "cvc": "123",
            "auth_header": "Basic dXNlcjpwYXNz",
            "private_pem": "opaque-pem-body",
            "x_api_key": "xk-secret-value",
            "jwt": "raw-jwt-value",
            "otp": "123456",
            "totp": "654321",
            "mfa_code": "111222",
            "recovery_code": "ABCD-EFGH",
            "session_id": "sess-opaque-123",
            "csrf_token": "csrf-val",
            "xsrf": "xsrf-val",
            "passphrase": "my-long-passphrase",
            "basic_auth": "dXNlcjpwYXNz",
            "nested": [
                {"user_pin": "4321", "card_holder": "Jane Doe", "inner": {"recovery_codes": ["R1", "R2"]}},
            ],
            "key_id": "k-2026-01",
            "api": "v1",
            "failure_count": 2,
        },
    )
    details = record["details"]
    for key_name in (
        "card_number",
        "credit_card",
        "debit_card",
        "pin",
        "cvc",
        "auth_header",
        "private_pem",
        "x_api_key",
        "jwt",
        "otp",
        "totp",
        "mfa_code",
        "recovery_code",
        "session_id",
        "csrf_token",
        "xsrf",
        "passphrase",
        "basic_auth",
    ):
        assert details[key_name] == "[REDACTED]"
    assert details["nested"][0]["user_pin"] == "[REDACTED]"
    assert details["nested"][0]["card_holder"] == "[REDACTED]"
    assert details["nested"][0]["inner"]["recovery_codes"] == "[REDACTED]"
    assert details["key_id"] == "k-2026-01"
    assert details["api"] == "v1"
    assert details["failure_count"] == 2


def test_crash_truncated_json_and_partial_write_detected(tmp_path: Path) -> None:
    """Partial/truncated trailing JSON entries fail verification and block reopen."""
    key = _key()
    log_file = tmp_path / "truncated.jsonl"

    with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
        audit.record_event(event_type="auth_login_success", severity="INFO", outcome="success")
        audit.record_event(event_type="authz_success", severity="INFO", outcome="success")

    # Simulate crash mid-write leaving a truncated 3rd JSON line.
    with log_file.open("a", encoding="utf-8") as handle:
        handle.write('{"sequence":3,"timestamp":"2026-12-26T00:00:00Z","det')

    res = verify_audit_log(log_file, hmac_key=key)
    assert res.valid is False
    assert res.reason == "malformed_json"
    assert res.failed_sequence == 3

    with pytest.raises(AuditIntegrityError):
        SecurityAuditLogger(log_path=log_file, hmac_key=key)


def test_alert_callback_exception_preserves_chain_and_cooldown_expires() -> None:
    """Raising inside on_alert leaves audit chain intact; cooldown expiry re-arms alert."""
    clock = FakeMonotonicClock()
    triggered: list[SecurityAlert] = []

    def flaky_callback(alert: SecurityAlert) -> None:
        triggered.append(alert)
        if len(triggered) == 1:
            raise RuntimeError("webhook unreachable")

    audit = SecurityAuditLogger(
        hmac_key=_key(),
        alert_threshold=10,
        alert_window_seconds=60.0,
        alert_cooldown_seconds=30.0,
        on_alert=flaky_callback,
    )

    with patch("security.audit.time.monotonic", clock):
        for _ in range(10):
            audit.record_event(
                event_type="auth_login_failure",
                severity="WARNING",
                outcome="failure",
                source_id="198.51.100.88",
            )

        # 11th failure triggers alert; callback raises, yet chain stays valid.
        with pytest.raises(RuntimeError, match="webhook unreachable"):
            audit.record_event(
                event_type="auth_login_failure",
                severity="WARNING",
                outcome="failure",
                source_id="198.51.100.88",
            )
        assert audit.verify_integrity().valid is True
        assert len(triggered) == 1

        # Inside 30s cooldown -> suppressed.
        _, sup = audit.record_event(
            event_type="auth_login_failure",
            severity="WARNING",
            outcome="failure",
            source_id="198.51.100.88",
        )
        assert sup is None

        # After 30s cooldown (still within 60s window) -> fresh alert fires.
        clock.advance(30.0)
        _, second = audit.record_event(
            event_type="auth_login_failure",
            severity="WARNING",
            outcome="failure",
            source_id="198.51.100.88",
        )
        assert second is not None
        assert len(triggered) == 2
        assert audit.verify_integrity().valid is True


def test_all_secure_action_audit_events_forwarded(tmp_path: Path) -> None:
    """action_mismatch, insufficient_capability, and rate_limit_blocked are audited."""
    key = _key()
    log_file = tmp_path / "all_events.jsonl"
    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
        failure_threshold=2,
        cooldown_seconds=30.0,
    )

    with SecurityAuditLogger(log_path=log_file, hmac_key=key) as audit:
        @secure_action(
            policy,
            expected_action="delete_user",
            required_capability="users:delete",
            log_hmac_key=key,
            audit_logger=audit,
        )
        def delete_user(request: Mapping[str, Any]) -> dict[str, Any]:
            return {"allowed": True, "status_code": 200}

        admin_no_cap = VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id="alice",
            role="admin",
            network_id="198.51.100.10",
            capabilities=frozenset({"users:read"}),
        )
        # 1. HTTP 400 request validation failures forwarded to audit logger.
        assert delete_user("not-a-dict", identity=admin_no_cap)["status_code"] == 400
        assert delete_user({"obj": object()}, identity=admin_no_cap)["status_code"] == 400
        # 2. action_mismatch (failure 1).
        assert delete_user({"action": "read_report"}, identity=admin_no_cap)["status_code"] == 403
        # 3. insufficient_capability (failure 2 -> opens circuit).
        assert delete_user({"action": "delete_user"}, identity=admin_no_cap)["status_code"] == 403
        # 4. rate_limit_blocked (circuit_open, includes suppressed_attempts).
        assert delete_user({"action": "delete_user"}, identity=admin_no_cap)["status_code"] == 429

        records = audit.get_records()
        reasons = [r["details"]["reason"] for r in records]
        types = [r["event_type"] for r in records]
        assert types == [
            "request_validation_failure",
            "request_validation_failure",
            "authz_denied",
            "authz_denied",
            "rate_limit_blocked",
        ]
        assert reasons == [
            "invalid_request_type",
            "invalid_request_payload",
            "action_mismatch",
            "insufficient_capability",
            "circuit_open",
        ]
        assert records[-1]["details"]["suppressed_attempts"] == 1
        assert audit.verify_integrity().valid is True


def test_repeated_close_fsync_and_concurrent_restart_chain(tmp_path: Path) -> None:
    """close() is idempotent; fsync writes and concurrent restart keep valid HMAC chain."""
    key = _key()
    log_file = tmp_path / "durable.jsonl"

    audit = SecurityAuditLogger(log_path=log_file, hmac_key=key, fsync_on_write=True)
    barrier = threading.Barrier(4)

    def writer(tid: int) -> None:
        barrier.wait()
        for i in range(5):
            audit.record_event(
                event_type="authz_success",
                severity="INFO",
                outcome="success",
                source_id=f"198.51.100.{tid}",
                details={"i": i},
            )

    threads = [threading.Thread(target=writer, args=(t,)) for t in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
        assert not t.is_alive()

    assert audit.verify_integrity().valid is True
    audit.close()
    audit.close()  # idempotent
    assert logging.getLogger("security.audit").propagate is False

    # Restart and append more entries onto verified chain.
    with SecurityAuditLogger(log_path=log_file, hmac_key=key, fsync_on_write=True) as reopened:
        rec, _ = reopened.record_event(
            event_type="auth_login_success",
            severity="INFO",
            outcome="success",
        )
        assert rec["sequence"] == 21
        assert reopened.verify_integrity().valid is True

    final_check = verify_audit_log(log_file, hmac_key=key)
    assert final_check.valid is True
    assert final_check.checked_entries == 21
