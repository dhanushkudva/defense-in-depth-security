"""Tamper-evident security audit logger with HMAC-SHA256 chaining and alerting.

Separates security audit records from ordinary application logs by writing
directly to an owned UTF-8 file handle, caller stream, or in-memory buffer
(keeping ``security.audit`` non-propagating as the logical channel), chains
every record using
keyed HMAC-SHA256 over deterministic JSON (reusing ``canonical_json_bytes``),
redacts sensitive data recursively (including nested structures), and raises a
``CRITICAL`` ``security_alert`` on the 11th authentication or authorization
failure from a single source within a 60-second sliding window.

Important Limitations:
    - **Tamper-evident, not immutable:** Local append-only files detect edits
      after the fact; they cannot prevent a privileged attacker from altering,
      replacing, or deleting the file.
    - **Tail truncation:** Deleting the newest N lines from the end of a local
      file leaves a valid prefix unless the latest ``entry_mac`` and
      ``sequence`` are periodically checkpointed to external WORM/SIEM storage.
    - **Key compromise:** Anyone possessing both the log file and the HMAC key
      can recompute a forged chain.
    - **Single-process state:** In-memory failure-window counters are not shared
      across multiple workers or hosts.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import logging
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

from .policy import (
    validate_client_id,
    validate_cooldown_seconds,
    validate_failure_threshold,
    validate_identifier,
    validate_max_clients,
)
from .signer import SignerSerializationError, canonical_json_bytes

logger_base = logging.getLogger("security.audit")
logger_base.propagate = False

GENESIS_HASH = "0" * 64
LOG_HMAC_ENV_VAR = "SECURITY_LOG_HMAC_KEY"
DEFAULT_ALERT_THRESHOLD = 10  # Alert triggers strictly ABOVE this count (11th failure).
DEFAULT_ALERT_WINDOW_SECONDS = 60.0
DEFAULT_MAX_SOURCES = 10_000
_MAX_REDACT_DEPTH = 16
_REDACT_MARKER = "[REDACTED]"

ALLOWED_SEVERITIES: frozenset[str] = frozenset({"INFO", "WARNING", "ERROR", "CRITICAL"})
DEFAULT_FAILURE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "auth_login_failure",
        "auth_session_failure",
        "authentication_failure",
        "authz_denied",
        "authz_failure",
        "authorization_failure",
    }
)

_REQUIRED_ENTRY_FIELDS: frozenset[str] = frozenset(
    {
        "sequence",
        "timestamp",
        "event_type",
        "severity",
        "outcome",
        "source_ref",
        "user_ref",
        "details",
        "prev_hash",
        "entry_mac",
    }
)

_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_HMAC_REF_RE = re.compile(r"^hmac-sha256:[0-9a-f]{16}$")

_SENSITIVE_KEY_EXACT: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "jwt",
        "otp",
        "totp",
        "mfa",
        "mfacode",
        "recovery",
        "recoverycode",
        "sessionid",
        "csrf",
        "xsrf",
        "apikey",
        "xapikey",
        "authorization",
        "authheader",
        "cookie",
        "signature",
        "ssn",
        "card",
        "creditcard",
        "cardnumber",
        "debitcard",
        "pin",
        "cvv",
        "cvc",
        "privatepem",
        "credential",
        "credentials",
        "security_vault_key",
        "security_signer_key",
        "security_log_hmac_key",
    }
)
_SENSITIVE_KEY_DIRECT_PARTS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "jwt",
        "otp",
        "totp",
        "mfa",
        "csrf",
        "xsrf",
        "apikey",
        "authorization",
        "cookie",
        "credential",
        "credentials",
        "signature",
        "cvv",
        "cvc",
        "pin",
        "ssn",
        "pan",
    }
)
_KEY_SPLIT_RE = re.compile(r"[^a-z0-9]+")

_SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"scrypt\$\d+\$\d+\$\d+\$[A-Za-z0-9_=-]+\$[A-Za-z0-9_=-]+"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bgAAAAA[A-Za-z0-9_-]{40,}"),
)


class AuditError(Exception):
    """Base exception for security audit logging errors."""


class AuditConfigurationError(AuditError):
    """Raised when persistent audit logger configuration or HMAC key is invalid."""


class AuditIntegrityError(AuditError):
    """Raised when an existing audit log chain fails integrity verification."""


@dataclass(frozen=True)
class AuditVerificationResult:
    """Result returned by ``verify_audit_log``."""

    valid: bool
    checked_entries: int
    failed_sequence: int | None
    reason: str
    last_entry_mac: str | None


@dataclass(frozen=True)
class SecurityAlert:
    """Structured alert emitted when a source exceeds the failure threshold."""

    source_ref: str
    failure_count: int
    window_seconds: float
    timestamp: str
    reason: str


@dataclass
class _SourceFailureWindow:
    timestamps: deque[float]
    last_alert_at: float | None = None


def _is_sensitive_key(key: object) -> bool:
    if type(key) is not str:
        return False
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_KEY_EXACT:
        return True
    parts = {p for p in _KEY_SPLIT_RE.split(lowered) if p}
    if parts & _SENSITIVE_KEY_DIRECT_PARTS:
        return True
    if "key" in parts and (
        parts & {"private", "encryption", "fernet", "hmac", "signing", "master", "api", "secret", "session", "access"}
    ):
        return True
    if "card" in parts and (
        parts & {"credit", "debit", "number", "num", "no", "data", "info", "details", "holder"}
    ):
        return True
    if "auth" in parts and (
        parts & {"header", "token", "secret", "key", "cookie", "credentials", "basic"}
    ):
        return True
    if "session" in parts and (parts & {"id", "token", "secret", "key", "cookie"}):
        return True
    if "recovery" in parts and (parts & {"code", "codes", "key", "token"}):
        return True
    if "private" in parts and (parts & {"pem", "key", "cert", "certificate"}):
        return True
    return False


def _scrub_string(value: str) -> str:
    for pattern in _SENSITIVE_VALUE_PATTERNS:
        if pattern.search(value):
            return _REDACT_MARKER
    return value


def redact_sensitive_data(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and secret-like values for safe logging.

    Note:
        Automatic redaction is a defense-in-depth safeguard only. Callers must
        never rely solely on it to pass raw secrets or credentials into logs.
    """
    if _depth > _MAX_REDACT_DEPTH:
        return "[TRUNCATED]"

    if value is None or type(value) in (bool, int):
        return value
    if type(value) is float:
        return value if (value == value and value not in (float("inf"), float("-inf"))) else "[NON_FINITE]"
    if type(value) is str:
        return _scrub_string(value)
    if type(value) is bytes:
        return _REDACT_MARKER
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            safe_key = k if type(k) is str else f"<{type(k).__name__}>"
            if _is_sensitive_key(safe_key):
                sanitized[safe_key] = _REDACT_MARKER
            else:
                sanitized[safe_key] = redact_sensitive_data(v, _depth=_depth + 1)
        return sanitized
    if isinstance(value, (list, tuple, set, frozenset)):
        return [redact_sensitive_data(item, _depth=_depth + 1) for item in value]
    return f"<{type(value).__name__}>"


def _compute_entry_mac(record_without_mac: Mapping[str, Any], hmac_key: bytes) -> str:
    canonical = canonical_json_bytes(record_without_mac)
    return hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()


def _resolve_audit_hmac_key(
    hmac_key: bytes | None,
    *,
    require_stable: bool,
) -> bytes:
    """Resolve HMAC key; persistent file-backed logs forbid ephemeral fallback."""
    from .decorator import _resolve_log_hmac_key, validate_log_hmac_key

    if hmac_key is not None:
        try:
            return validate_log_hmac_key(hmac_key)
        except (TypeError, ValueError) as exc:
            raise AuditConfigurationError(str(exc)) from exc

    env_val = os.environ.get(LOG_HMAC_ENV_VAR)
    if env_val is not None:
        if not env_val:
            raise AuditConfigurationError(
                f"{LOG_HMAC_ENV_VAR} is set but empty; provide at least 32 UTF-8 bytes."
            )
        try:
            return validate_log_hmac_key(env_val.encode("utf-8"))
        except (UnicodeEncodeError, TypeError, ValueError) as exc:
            raise AuditConfigurationError(str(exc)) from exc

    if require_stable:
        raise AuditConfigurationError(
            f"Persistent file-backed audit logging requires a stable '{LOG_HMAC_ENV_VAR}' "
            "or explicit hmac_key (>= 32 bytes). Ephemeral fallback is disabled."
        )

    return _resolve_log_hmac_key(None)


def _is_valid_utc_timestamp(value: object) -> bool:
    """Validate that *value* is a UTC ISO-8601 timestamp string ending in 'Z'."""
    if type(value) is not str or not value.endswith("Z"):
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _is_valid_identifier_str(value: object) -> bool:
    try:
        validate_identifier(value, field_name="field")
    except (TypeError, ValueError):
        return False
    return True


def _verify_lines(lines: list[str], hmac_key: bytes) -> AuditVerificationResult:
    """Verify a sequence of JSONL audit log lines strictly and fail-closed."""
    expected_sequence = 1
    expected_prev_hash = GENESIS_HASH

    non_empty_found = False
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            # Blank lines inside a chained audit file indicate corruption/tampering.
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="blank_or_corrupted_line",
                last_entry_mac=expected_prev_hash if non_empty_found else None,
            )
        non_empty_found = True

        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="malformed_json",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        if type(entry) is not dict:
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="non_object_entry",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        entry_keys = entry.keys()
        if not _REQUIRED_ENTRY_FIELDS.issubset(entry_keys):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="missing_required_fields",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )
        if entry_keys != _REQUIRED_ENTRY_FIELDS:
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="unexpected_fields",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        seq = entry["sequence"]
        if type(seq) is not int or seq != expected_sequence:
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="sequence_mismatch",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        if not _is_valid_utc_timestamp(entry["timestamp"]):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_timestamp",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        if not _is_valid_identifier_str(entry["event_type"]):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_event_type",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        if type(entry["severity"]) is not str or entry["severity"] not in ALLOWED_SEVERITIES:
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_severity",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        if not _is_valid_identifier_str(entry["outcome"]):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_outcome",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        source_ref = entry["source_ref"]
        if type(source_ref) is not str or (
            source_ref != "unavailable" and not _HMAC_REF_RE.fullmatch(source_ref)
        ):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_source_ref",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        user_ref = entry["user_ref"]
        if user_ref is not None and (
            type(user_ref) is not str or not _HMAC_REF_RE.fullmatch(user_ref)
        ):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_user_ref",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        if type(entry["details"]) is not dict:
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_details",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        prev_hash = entry["prev_hash"]
        if type(prev_hash) is not str or not hmac.compare_digest(prev_hash, expected_prev_hash):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="broken_hash_chain",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        recorded_mac = entry["entry_mac"]
        if type(recorded_mac) is not str or not _HEX_SHA256_RE.fullmatch(recorded_mac):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_entry_mac_format",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        record_without_mac = {k: v for k, v in entry.items() if k != "entry_mac"}
        try:
            computed_mac = _compute_entry_mac(record_without_mac, hmac_key)
        except SignerSerializationError:
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="unserializable_entry",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        if not hmac.compare_digest(computed_mac, recorded_mac):
            return AuditVerificationResult(
                valid=False,
                checked_entries=expected_sequence - 1,
                failed_sequence=expected_sequence,
                reason="invalid_entry_mac",
                last_entry_mac=expected_prev_hash if expected_sequence > 1 else None,
            )

        expected_prev_hash = recorded_mac
        expected_sequence += 1

    if not non_empty_found:
        return AuditVerificationResult(
            valid=True,
            checked_entries=0,
            failed_sequence=None,
            reason="empty_log",
            last_entry_mac=GENESIS_HASH,
        )

    return AuditVerificationResult(
        valid=True,
        checked_entries=expected_sequence - 1,
        failed_sequence=None,
        reason="ok",
        last_entry_mac=expected_prev_hash,
    )


def _read_and_verify_file(target: Path, hmac_key: bytes) -> AuditVerificationResult:
    """Read, verify chain integrity, and enforce trailing newline consistently."""
    if not target.exists():
        return AuditVerificationResult(
            valid=False,
            checked_entries=0,
            failed_sequence=None,
            reason="log_file_not_found",
            last_entry_mac=None,
        )

    try:
        raw_bytes = target.read_bytes()
    except OSError:
        return AuditVerificationResult(
            valid=False,
            checked_entries=0,
            failed_sequence=None,
            reason="unreadable_log_file",
            last_entry_mac=None,
        )

    if not raw_bytes:
        return AuditVerificationResult(
            valid=True,
            checked_entries=0,
            failed_sequence=None,
            reason="empty_log",
            last_entry_mac=GENESIS_HASH,
        )

    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return AuditVerificationResult(
            valid=False,
            checked_entries=0,
            failed_sequence=None,
            reason="unreadable_log_file",
            last_entry_mac=None,
        )

    verification = _verify_lines(content.splitlines(), hmac_key)
    if not verification.valid:
        return verification

    if not raw_bytes.endswith(b"\n"):
        return AuditVerificationResult(
            valid=False,
            checked_entries=0,
            failed_sequence=None,
            reason="missing_trailing_newline",
            last_entry_mac=None,
        )

    return verification


def verify_audit_log(
    log_path: str | Path,
    *,
    hmac_key: bytes | None = None,
) -> AuditVerificationResult:
    """Verify integrity and chain linkage of a JSONL audit log file."""
    target = Path(log_path)
    resolved_key = _resolve_audit_hmac_key(hmac_key, require_stable=True)
    return _read_and_verify_file(target, resolved_key)


class SecurityAuditLogger:
    """Thread-safe, tamper-evident security audit trail with sliding-window alerting.

    Writes canonical JSON Lines entries chained via keyed HMAC-SHA256 directly
    to an owned UTF-8 file handle, caller stream, or in-memory buffer—isolated
    from ordinary application logs and without allocating per-instance child
    loggers in Python's global logging registry.
    """

    def __init__(
        self,
        *,
        log_path: str | Path | None = None,
        stream: io.TextIOBase | None = None,
        hmac_key: bytes | None = None,
        alert_threshold: int = DEFAULT_ALERT_THRESHOLD,
        alert_window_seconds: float = DEFAULT_ALERT_WINDOW_SECONDS,
        alert_cooldown_seconds: float | None = None,
        max_sources: int = DEFAULT_MAX_SOURCES,
        failure_event_types: frozenset[str] = DEFAULT_FAILURE_EVENT_TYPES,
        on_alert: Callable[[SecurityAlert], None] | None = None,
        fsync_on_write: bool = False,
    ) -> None:
        if log_path is not None and stream is not None:
            raise AuditConfigurationError("Specify either log_path or stream, not both.")
        if on_alert is not None and not callable(on_alert):
            raise AuditConfigurationError("on_alert must be callable or None.")
        if type(fsync_on_write) is not bool:
            raise AuditConfigurationError("fsync_on_write must be an exact bool.")
        if type(failure_event_types) is not frozenset or not failure_event_types:
            raise AuditConfigurationError(
                "failure_event_types must be a non-empty exact frozenset[str]."
            )
        for ev in failure_event_types:
            validate_identifier(ev, field_name="failure_event_type")

        self._alert_threshold = validate_failure_threshold(alert_threshold)
        self._alert_window_seconds = validate_cooldown_seconds(alert_window_seconds)
        self._alert_cooldown_seconds = (
            self._alert_window_seconds
            if alert_cooldown_seconds is None
            else validate_cooldown_seconds(alert_cooldown_seconds)
        )
        self._max_sources = validate_max_clients(max_sources)
        self._failure_event_types = failure_event_types
        self._on_alert = on_alert

        # Persistent file-backed logs MUST have a stable key (no ephemeral fallback).
        self._log_path = Path(log_path) if log_path is not None else None
        self._hmac_key = _resolve_audit_hmac_key(
            hmac_key,
            require_stable=self._log_path is not None,
        )

        self._sequence = 0
        self._prev_hash = GENESIS_HASH
        self._lock = threading.Lock()
        self._failure_windows: OrderedDict[str, _SourceFailureWindow] = OrderedDict()
        self._unknown_source_window: _SourceFailureWindow | None = None
        self._closed = False
        self._write_failed = False
        self._fsync_on_write = fsync_on_write

        # Avoid allocating unique UUID loggers in Python's global logging registry.
        # Audit writes go directly to an owned handle, completely isolated from root/app logs.
        self._owns_stream = False
        if self._log_path is not None:
            self._initialize_persistent_file()
            self._stream: io.TextIOBase | None = open(
                self._log_path,
                mode="a",
                encoding="utf-8",
                newline="\n",
            )
            self._owns_stream = True
        elif stream is not None:
            self._stream = stream
        else:
            self._stream = io.StringIO()
            self._owns_stream = True

    def __repr__(self) -> str:
        return "SecurityAuditLogger(<redacted>)"

    def __enter__(self) -> SecurityAuditLogger:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _sync_parent_dir(self) -> None:
        """Best-effort parent-directory fsync on POSIX after file creation."""
        if self._log_path is None or os.name == "nt":
            return
        try:
            dir_fd = os.open(self._log_path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass

    def _initialize_persistent_file(self) -> None:
        assert self._log_path is not None
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        if self._log_path.exists() and self._log_path.stat().st_size > 0:
            # Fail closed: single-pass verification including trailing newline.
            verification = _read_and_verify_file(self._log_path, self._hmac_key)
            if not verification.valid:
                raise AuditIntegrityError(
                    "Existing audit log failed integrity verification "
                    f"(reason={verification.reason}, "
                    f"failed_sequence={verification.failed_sequence})."
                )
            self._sequence = verification.checked_entries
            self._prev_hash = verification.last_entry_mac or GENESIS_HASH
        else:
            existed = self._log_path.exists()
            self._log_path.touch(exist_ok=True)
            try:
                os.chmod(self._log_path, 0o600)
            except OSError:
                pass
            if not existed and self._fsync_on_write:
                self._sync_parent_dir()

    @property
    def logger_name(self) -> str:
        """Logical name of the isolated non-propagating audit channel."""
        return logger_base.name

    @property
    def log_path(self) -> Path | None:
        """Filesystem path for persistent JSONL audit output, if configured."""
        return self._log_path

    def close(self) -> None:
        """Flush and close the owned audit output handle (idempotent)."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._stream is not None:
                try:
                    self._stream.flush()
                finally:
                    if self._owns_stream:
                        self._stream.close()
                    self._stream = None

    def get_records(self) -> list[dict[str, Any]]:
        """Read parsed JSON object records from the backing file or buffer.

        Raises:
            AuditIntegrityError: If any line is malformed JSON or not a JSON object.
        """
        with self._lock:
            if self._log_path is not None:
                try:
                    content = self._log_path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    raise AuditIntegrityError("Audit log file could not be read.") from exc
            elif isinstance(self._stream, io.StringIO):
                content = self._stream.getvalue()
            else:
                return []

        records: list[dict[str, Any]] = []
        for idx, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                raise AuditIntegrityError(
                    f"Audit log contains blank or corrupted line at index {idx}."
                )
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditIntegrityError(
                    f"Audit log contains malformed JSON at line {idx}."
                ) from exc
            if type(parsed) is not dict:
                raise AuditIntegrityError(
                    f"Audit log entry at line {idx} is not a JSON object."
                )
            records.append(parsed)
        return records

    def verify_integrity(self) -> AuditVerificationResult:
        """Verify the integrity of the current file-backed or in-memory chain."""
        with self._lock:
            if self._log_path is not None:
                return _read_and_verify_file(self._log_path, self._hmac_key)
            if isinstance(self._stream, io.StringIO):
                content = self._stream.getvalue()
                verification = _verify_lines(content.splitlines(), self._hmac_key)
                if not verification.valid:
                    return verification
                if content and not content.endswith("\n"):
                    return AuditVerificationResult(
                        valid=False,
                        checked_entries=0,
                        failed_sequence=None,
                        reason="missing_trailing_newline",
                        last_entry_mac=None,
                    )
                return verification
            return AuditVerificationResult(
                valid=False,
                checked_entries=0,
                failed_sequence=None,
                reason="stream_not_readable",
                last_entry_mac=None,
            )

    def _emit_unlocked(
        self,
        *,
        event_type: str,
        severity: str,
        outcome: str,
        source_ref: str,
        user_ref: str | None,
        details: Mapping[str, Any],
        timestamp: str,
    ) -> dict[str, Any]:
        """Assign sequence, compute HMAC chain link, write, and flush under lock."""
        if self._closed or self._stream is None:
            raise AuditError("SecurityAuditLogger is closed.")
        if self._write_failed:
            raise AuditIntegrityError(
                "Audit logger is halted after a prior write error; "
                "reopen and verify the chain before appending."
            )

        next_sequence = self._sequence + 1
        record: dict[str, Any] = {
            "sequence": next_sequence,
            "timestamp": timestamp,
            "event_type": event_type,
            "severity": severity,
            "outcome": outcome,
            "source_ref": source_ref,
            "user_ref": user_ref,
            "details": details,
            "prev_hash": self._prev_hash,
        }
        entry_mac = _compute_entry_mac(record, self._hmac_key)
        record["entry_mac"] = entry_mac

        serialized = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        try:
            self._stream.write(serialized + "\n")
            self._stream.flush()
            if self._fsync_on_write and self._log_path is not None:
                os.fsync(self._stream.fileno())
        except Exception as exc:
            # Fail closed: do NOT advance sequence/prev_hash and halt further writes
            # because a partial line may have reached the underlying file/stream.
            self._write_failed = True
            raise AuditError("Failed to persist security audit record.") from exc

        # Advance chain state strictly after write/flush/optional fsync completes.
        self._sequence = next_sequence
        self._prev_hash = entry_mac
        return record

    def _prune_failure_windows_unlocked(self, now: float) -> None:
        cutoff = now - self._alert_window_seconds
        expired_keys: list[str] = []
        for key, win in self._failure_windows.items():
            while win.timestamps and win.timestamps[0] <= cutoff:
                win.timestamps.popleft()
            if not win.timestamps and (
                win.last_alert_at is None or (now - win.last_alert_at) >= self._alert_cooldown_seconds
            ):
                expired_keys.append(key)
        for key in expired_keys:
            del self._failure_windows[key]

    def _track_failure_and_maybe_alert_unlocked(
        self,
        *,
        source_id: str | None,
        source_ref: str,
        timestamp: str,
    ) -> SecurityAlert | None:
        now = time.monotonic()
        cutoff = now - self._alert_window_seconds

        if source_id is None:
            if self._unknown_source_window is None:
                self._unknown_source_window = _SourceFailureWindow(timestamps=deque())
            win = self._unknown_source_window
        else:
            existing = self._failure_windows.get(source_id)
            if existing is None:
                if len(self._failure_windows) >= self._max_sources:
                    self._prune_failure_windows_unlocked(now)
                if len(self._failure_windows) >= self._max_sources:
                    self._failure_windows.popitem(last=False)
                existing = _SourceFailureWindow(timestamps=deque())
                self._failure_windows[source_id] = existing
            else:
                self._failure_windows.move_to_end(source_id)
            win = existing

        while win.timestamps and win.timestamps[0] <= cutoff:
            win.timestamps.popleft()
        win.timestamps.append(now)

        count = len(win.timestamps)
        if count <= self._alert_threshold:
            return None

        if (
            win.last_alert_at is not None
            and (now - win.last_alert_at) < self._alert_cooldown_seconds
        ):
            return None

        alert = SecurityAlert(
            source_ref=source_ref,
            failure_count=count,
            window_seconds=self._alert_window_seconds,
            timestamp=timestamp,
            reason="auth_failure_threshold_exceeded",
        )
        # Persist the alert record FIRST; only stamp last_alert_at on success.
        self._emit_unlocked(
            event_type="security_alert",
            severity="CRITICAL",
            outcome="alert",
            source_ref=source_ref,
            user_ref=None,
            details={
                "alert_reason": alert.reason,
                "failure_count": alert.failure_count,
                "window_seconds": alert.window_seconds,
            },
            timestamp=timestamp,
        )
        win.last_alert_at = now
        return alert

    def record_event(
        self,
        *,
        event_type: str,
        severity: str = "INFO",
        outcome: str = "recorded",
        source_id: str | None = None,
        user_id: str | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, Any], SecurityAlert | None]:
        """Append a redacted, HMAC-chained audit event and evaluate alert threshold.

        Returns ``(entry_record, alert_or_none)``.
        """
        from .decorator import _hmac_identifier

        validated_event = validate_identifier(event_type, field_name="event_type")
        if type(severity) is not str or severity not in ALLOWED_SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(ALLOWED_SEVERITIES)}.")
        validated_outcome = validate_identifier(outcome, field_name="outcome")

        validated_source: str | None = None
        if source_id is not None:
            validated_source = validate_client_id(source_id, field_name="source_id")

        validated_user: str | None = None
        if user_id is not None:
            validated_user = validate_client_id(user_id, field_name="user_id")

        safe_details: dict[str, Any] = {}
        if details is not None:
            if not isinstance(details, Mapping):
                raise TypeError("details must be a mapping or None.")
            redacted = redact_sensitive_data(details)
            safe_details = redacted if type(redacted) is dict else {}

        source_ref = (
            _hmac_identifier(validated_source, self._hmac_key) or "unavailable"
            if validated_source is not None
            else "unavailable"
        )
        user_ref = (
            _hmac_identifier(validated_user, self._hmac_key)
            if validated_user is not None
            else None
        )
        timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        alert: SecurityAlert | None = None
        with self._lock:
            record = self._emit_unlocked(
                event_type=validated_event,
                severity=severity,
                outcome=validated_outcome,
                source_ref=source_ref,
                user_ref=user_ref,
                details=safe_details,
                timestamp=timestamp,
            )
            if validated_event in self._failure_event_types and validated_outcome == "failure":
                alert = self._track_failure_and_maybe_alert_unlocked(
                    source_id=validated_source,
                    source_ref=source_ref,
                    timestamp=timestamp,
                )

        # Invoke optional alert callback outside lock to prevent deadlocks.
        if alert is not None and self._on_alert is not None:
            self._on_alert(alert)

        return record, alert
