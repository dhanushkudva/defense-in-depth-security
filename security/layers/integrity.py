"""Cryptographic Integrity Gate enforcing HMAC-SHA256 verification at the storage boundary.

Design & Trust Model:
    - Storage is treated as **untrusted**: application code requests records by
      ``record_id`` only; this gate fetches the stored envelope, validates
      schema/fields/key lifecycle, verifies HMAC-SHA256 over canonical JSON
      (reusing ``security.signer.canonical_json_bytes``) in constant time, and
      returns a fresh defensive copy of the **exact verified snapshot**.
    - Key rotation & migration: only the single ``active`` key may sign new
      records; ``retired`` keys may verify legacy records; ``revoked`` keys may
      never sign or verify. Migration verifies the old record first, re-signs
      with the active key, and uses atomic ``compare_and_replace`` so failed or
      conflicting migrations leave original storage unchanged.
    - Rollback Limitation: HMAC-SHA256 alone **cannot** detect rollback/replay
      of an entire older, validly signed record (same ``record_id``, valid
      signature under an active or retired key). Preventing rollback requires
      trusted monotonic version counters or externally anchored checkpoints
      (e.g., WORM storage, consensus log, or hardware monotonic counter).
    - Educational Scope: This in-memory reference implementation is **not**
      production-ready and does not replace KMS/HSM-backed key management or
      transactional database integrity controls.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import math
import re
import threading
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from ..audit import AuditError, SecurityAuditLogger
from ..policy import IDENTIFIER_RE, validate_identifier
from ..signer import MIN_SIGNER_KEY_BYTES, SignerSerializationError, canonical_json_bytes

if TYPE_CHECKING:
    pass

_HEX_SHA256_ANYCASE_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_JSON_DEPTH = 32
_MAX_SCHEMA_VERSION = 1_000_000
_REQUIRED_ENVELOPE_FIELDS: frozenset[str] = frozenset(
    {"record_id", "schema_version", "key_id", "signature", "data"}
)
_REQUIRED_KEY_CONFIG_FIELDS: frozenset[str] = frozenset({"key", "status"})
_ALLOWED_KEY_CONFIG_FIELDS: frozenset[str] = frozenset({"key", "status", "metadata"})


class KeyStatus(str, Enum):
    """Allowed lifecycle states for HMAC signing/verification keys."""

    ACTIVE = "active"
    RETIRED = "retired"
    REVOKED = "revoked"


class IntegrityFailureCategory(str, Enum):
    """Distinct audit failure categories emitted by the integrity gate."""

    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    UNKNOWN_KEY = "UNKNOWN_KEY"
    REVOKED_KEY = "REVOKED_KEY"
    INVALID_FORMAT = "INVALID_FORMAT"
    INVALID_RECORD = "INVALID_RECORD"
    KEY_CONFIGURATION_FAILURE = "KEY_CONFIGURATION_FAILURE"
    AUDIT_FAILURE = "AUDIT_FAILURE"


class IntegrityGateError(Exception):
    """Base exception for Cryptographic Integrity Gate failures (no secrets)."""


class KeyRegistryError(IntegrityGateError):
    """Raised when key registry configuration or key-lifecycle rules fail."""


class RecordValidationError(IntegrityGateError):
    """Raised when record IDs, schema versions, or payloads are invalid."""


class RecordNotFoundError(IntegrityGateError):
    """Raised when a requested record ID does not exist in storage."""


class StorageIntegrityError(IntegrityGateError):
    """Raised when storage read or atomic replace operations fail."""


class RecordIntegrityError(IntegrityGateError):
    """Raised when a stored record fails integrity or format verification."""

    def __init__(
        self,
        message: str,
        *,
        category: IntegrityFailureCategory,
        record_id: str | None = None,
        key_id: str | None = None,
        correlation_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.category = category
        self.record_id = record_id
        self.key_id = key_id
        self.correlation_id = correlation_id


class AuditPersistenceError(IntegrityGateError):
    """Raised when persisting a failure audit record fails (fail-closed)."""

    def __init__(
        self,
        message: str,
        *,
        category: IntegrityFailureCategory = IntegrityFailureCategory.AUDIT_FAILURE,
    ) -> None:
        super().__init__(message)
        self.category = category


def _is_safe_identifier(value: object) -> bool:
    return type(value) is str and IDENTIFIER_RE.fullmatch(value) is not None


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _snapshot_json_value(
    value: Any,
    *,
    _depth: int = 0,
    _ancestors: set[int] | None = None,
) -> Any:
    """Validate strict JSON-compatible data and return a detached snapshot.

    Accepts exact ``dict``/``MappingProxyType`` (with exact ``str`` keys), exact
    ``list``, ``str``, ``int``, finite ``float``, ``bool``, and ``None``.
    Rejects unsupported types, non-finite numbers, subclasses, cycles, and
    excessive nesting depth.
    """
    if _depth > _MAX_JSON_DEPTH:
        raise RecordValidationError("Record nesting exceeds maximum allowed depth.")

    if value is None or type(value) is bool or type(value) is int or type(value) is str:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise RecordValidationError("Record contains non-finite numeric value.")
        return value

    ancestors = set() if _ancestors is None else _ancestors
    obj_id = id(value)
    if obj_id in ancestors:
        raise RecordValidationError("Record contains cyclic container reference.")

    if type(value) in (dict, MappingProxyType):
        ancestors.add(obj_id)
        try:
            snapshot: dict[str, Any] = {}
            for k, v in list(value.items()):
                if type(k) is not str:
                    raise RecordValidationError("Record mapping keys must be exact str.")
                snapshot[k] = _snapshot_json_value(
                    v, _depth=_depth + 1, _ancestors=ancestors
                )
            return snapshot
        finally:
            ancestors.discard(obj_id)

    if type(value) is list:
        ancestors.add(obj_id)
        try:
            return [
                _snapshot_json_value(item, _depth=_depth + 1, _ancestors=ancestors)
                for item in list(value)
            ]
        finally:
            ancestors.discard(obj_id)

    raise RecordValidationError(
        f"Unsupported non-JSON-compatible value type: {type(value).__name__}."
    )


def _freeze_metadata(value: Any, *, _depth: int = 0) -> Any:
    """Recursively freeze validated JSON-compatible key metadata."""
    snapshot = _snapshot_json_value(value, _depth=_depth)
    return _freeze_snapshot(snapshot)


def _freeze_snapshot(value: Any) -> Any:
    if type(value) is dict:
        return MappingProxyType({k: _freeze_snapshot(v) for k, v in value.items()})
    if type(value) is list:
        return tuple(_freeze_snapshot(item) for item in value)
    return value


def _thaw_frozen_snapshot(value: Any) -> Any:
    """Return a fresh mutable JSON-compatible copy from a frozen snapshot."""
    if type(value) is MappingProxyType:
        return {k: _thaw_frozen_snapshot(v) for k, v in value.items()}
    if type(value) is tuple:
        return [_thaw_frozen_snapshot(item) for item in value]
    return value


def _validate_schema_version(value: object) -> int:
    if type(value) is not int or value < 1 or value > _MAX_SCHEMA_VERSION:
        raise RecordValidationError(
            f"schema_version must be an exact int in [1, {_MAX_SCHEMA_VERSION}]."
        )
    return value


def _normalize_signature(signature: object) -> str:
    """Require exact 64-character hex SHA-256 HMAC and return lowercase."""
    if type(signature) is not str or not _HEX_SHA256_ANYCASE_RE.fullmatch(signature):
        raise RecordIntegrityError(
            "Signature must be a 64-character hexadecimal SHA-256 HMAC.",
            category=IntegrityFailureCategory.INVALID_FORMAT,
        )
    return signature.lower()


def _parse_key_status(value: object) -> KeyStatus:
    if type(value) is KeyStatus:
        return value
    if type(value) is str:
        try:
            return KeyStatus(value)
        except ValueError as exc:
            raise KeyRegistryError(
                "Key status must be one of 'active', 'retired', or 'revoked'."
            ) from exc
    raise KeyRegistryError(
        "Key status must be one of 'active', 'retired', or 'revoked'."
    )


def _validate_key_bytes(value: object) -> bytes:
    if type(value) is not bytes:
        raise KeyRegistryError(
            f"Signing key must be exact immutable bytes, got {type(value).__name__}."
        )
    if len(value) < MIN_SIGNER_KEY_BYTES:
        raise KeyRegistryError(
            f"Signing key must be at least {MIN_SIGNER_KEY_BYTES} bytes long."
        )
    return value


def _canonical_signed_payload(
    *,
    record_id: str,
    schema_version: int,
    data_snapshot: Mapping[str, Any],
) -> bytes:
    """Build deterministic canonical JSON bytes binding ID, schema version, and data."""
    envelope = {
        "record_id": record_id,
        "schema_version": schema_version,
        "data": data_snapshot,
    }
    try:
        return canonical_json_bytes(envelope)
    except SignerSerializationError as exc:
        raise RecordValidationError(
            "Record payload cannot be serialized deterministically as JSON."
        ) from exc


def _compute_hmac_hex(key: bytes, payload_bytes: bytes) -> str:
    return hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class SigningKeyEntry:
    """Immutable descriptor for a single signing/verification key."""

    key_id: str
    key: bytes
    status: KeyStatus
    metadata: Mapping[str, Any] = MappingProxyType({})

    def __post_init__(self) -> None:
        try:
            validate_identifier(self.key_id, field_name="key_id")
        except (TypeError, ValueError) as exc:
            raise KeyRegistryError(str(exc)) from exc
        _validate_key_bytes(self.key)
        normalized_status = _parse_key_status(self.status)
        if type(self.status) is not KeyStatus:
            object.__setattr__(self, "status", normalized_status)
        if type(self.metadata) not in (dict, MappingProxyType):
            raise KeyRegistryError("Key metadata must be a mapping.")
        try:
            frozen_meta = _freeze_metadata(self.metadata)
        except RecordValidationError as exc:
            raise KeyRegistryError(f"Invalid key metadata: {exc}") from exc
        object.__setattr__(self, "metadata", frozen_meta)

    def __repr__(self) -> str:
        return (
            f"SigningKeyEntry(key_id={self.key_id!r}, "
            f"status={self.status.value!r}, key=<redacted>)"
        )


def _coerce_key_entry(key_id: str, raw: object) -> SigningKeyEntry:
    try:
        validated_id = validate_identifier(key_id, field_name="key_id")
    except (TypeError, ValueError) as exc:
        raise KeyRegistryError(str(exc)) from exc

    if isinstance(raw, SigningKeyEntry):
        if raw.key_id != validated_id:
            raise KeyRegistryError(
                "Registry key_id does not match SigningKeyEntry.key_id."
            )
        # Reconstruct defensively so nested metadata is freshly frozen.
        return SigningKeyEntry(
            key_id=raw.key_id,
            key=raw.key,
            status=raw.status,
            metadata=raw.metadata,
        )

    if type(raw) not in (dict, MappingProxyType):
        raise KeyRegistryError(
            "Key configuration must be a SigningKeyEntry or mapping."
        )

    raw_keys = raw.keys()
    if not _REQUIRED_KEY_CONFIG_FIELDS.issubset(raw_keys):
        raise KeyRegistryError(
            "Key configuration must include required fields 'key' and 'status'."
        )
    if not set(raw_keys).issubset(_ALLOWED_KEY_CONFIG_FIELDS):
        raise KeyRegistryError(
            "Key configuration contains unexpected fields."
        )

    return SigningKeyEntry(
        key_id=validated_id,
        key=raw["key"],
        status=raw["status"],
        metadata=raw.get("metadata", {}),
    )


@dataclass(frozen=True)
class PublicKeyInfo:
    """Secret-free public descriptor for a key in ``KeyRegistry``.

    Encapsulates key lifecycle metadata without exposing raw secret key bytes.
    """

    key_id: str
    status: KeyStatus
    metadata: Mapping[str, Any] = MappingProxyType({})

    def __repr__(self) -> str:
        return (
            f"PublicKeyInfo(key_id={self.key_id!r}, "
            f"status={self.status.value!r})"
        )


def _to_public_key_info(entry: SigningKeyEntry) -> PublicKeyInfo:
    return PublicKeyInfo(
        key_id=entry.key_id,
        status=entry.status,
        metadata=entry.metadata,
    )


class KeyRegistry:
    """Immutable HMAC key registry enforcing exactly one active signing key.

    Public inspection methods return secret-free ``PublicKeyInfo`` descriptors
    and never expose raw signing key bytes. Key-material access is kept private
    to internal signing and verification paths.

    Note:
        Python provides encapsulation by convention, not memory isolation.
        Malicious code executing inside the same process can still inspect
        private attributes or bypass ``__setattr__`` via ``object.__setattr__()``.
    """

    def __init__(self, entries: Mapping[str, SigningKeyEntry | Mapping[str, Any]]) -> None:
        if type(entries) not in (dict, MappingProxyType):
            raise KeyRegistryError("Key registry must be a mapping.")
        # Defensive copy before validation/wrapping so caller mutations have no effect.
        copied_input = dict(entries.items())
        if not copied_input:
            raise KeyRegistryError("Key registry must not be empty.")

        validated: dict[str, SigningKeyEntry] = {}
        active_ids: list[str] = []
        for k_id, raw_cfg in copied_input.items():
            entry = _coerce_key_entry(k_id, raw_cfg)
            validated[entry.key_id] = entry
            if entry.status is KeyStatus.ACTIVE:
                active_ids.append(entry.key_id)

        if len(active_ids) != 1:
            raise KeyRegistryError(
                f"Key registry must contain exactly one active key, found {len(active_ids)}."
            )

        object.__setattr__(self, "_entries", MappingProxyType(validated))
        object.__setattr__(self, "_active_key_id", active_ids[0])
        object.__setattr__(self, "_initialized", True)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("KeyRegistry is immutable and cannot be modified.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("KeyRegistry is immutable and cannot be modified.")

    def __repr__(self) -> str:
        return (
            f"KeyRegistry(active_key_id={self._active_key_id!r}, "
            f"count={len(self._entries)})"
        )

    @property
    def active_key_id(self) -> str:
        """Read-only ID of the sole active signing key."""
        return self._active_key_id

    def key_ids(self) -> frozenset[str]:
        """Return an immutable set of all registered key IDs."""
        return frozenset(self._entries.keys())

    def active_key(self) -> PublicKeyInfo:
        """Return secret-free metadata for the sole active signing key."""
        return _to_public_key_info(self._entries[self._active_key_id])

    def _active_signing_key(self) -> SigningKeyEntry:
        """Internal only: return the sole active key entry for HMAC signing."""
        return self._entries[self._active_key_id]

    def get_key(self, key_id: str) -> PublicKeyInfo | None:
        """Return secret-free metadata for a registered key, or ``None`` if absent."""
        if type(key_id) is not str:
            return None
        entry = self._entries.get(key_id)
        return None if entry is None else _to_public_key_info(entry)

    def get_status(self, key_id: str) -> KeyStatus | None:
        """Return the lifecycle status of *key_id*, or ``None`` if absent."""
        if type(key_id) is not str:
            return None
        entry = self._entries.get(key_id)
        return None if entry is None else entry.status

    def get_verification_key(
        self,
        key_id: str,
        *,
        record_id: str | None = None,
        correlation_id: str | None = None,
    ) -> PublicKeyInfo:
        """Validate *key_id* is active or retired and return secret-free info."""
        entry = self._get_verification_key_entry(
            key_id,
            record_id=record_id,
            correlation_id=correlation_id,
        )
        return _to_public_key_info(entry)

    def _get_verification_key_entry(
        self,
        key_id: str,
        *,
        record_id: str | None = None,
        correlation_id: str | None = None,
    ) -> SigningKeyEntry:
        """Internal only: return an active or retired key entry for verification."""
        entry = self._entries.get(key_id)
        if entry is None:
            raise RecordIntegrityError(
                "Unknown signing key.",
                category=IntegrityFailureCategory.UNKNOWN_KEY,
                record_id=record_id,
                key_id=key_id if _is_safe_identifier(key_id) else None,
                correlation_id=correlation_id,
            )
        if entry.status is KeyStatus.REVOKED:
            raise RecordIntegrityError(
                "Signing key is revoked and cannot verify records.",
                category=IntegrityFailureCategory.REVOKED_KEY,
                record_id=record_id,
                key_id=entry.key_id,
                correlation_id=correlation_id,
            )
        return entry

    def rotate_active_key(
        self,
        new_key_id: str,
        new_key: bytes,
        *,
        metadata: Mapping[str, Any] | None = None,
        revoke_previous: bool = False,
    ) -> KeyRegistry:
        """Return a new immutable registry promoting *new_key_id* to ``active``."""
        if type(revoke_previous) is not bool:
            raise KeyRegistryError("revoke_previous must be an exact bool.")
        try:
            validated_id = validate_identifier(new_key_id, field_name="key_id")
        except (TypeError, ValueError) as exc:
            raise KeyRegistryError(str(exc)) from exc
        if validated_id in self._entries:
            raise KeyRegistryError("New active key_id already exists in registry.")

        new_entries: dict[str, SigningKeyEntry] = {}
        previous_status = KeyStatus.REVOKED if revoke_previous else KeyStatus.RETIRED
        for k_id, existing in self._entries.items():
            if existing.status is KeyStatus.ACTIVE:
                new_entries[k_id] = SigningKeyEntry(
                    key_id=existing.key_id,
                    key=existing.key,
                    status=previous_status,
                    metadata=existing.metadata,
                )
            else:
                new_entries[k_id] = existing

        new_entries[validated_id] = SigningKeyEntry(
            key_id=validated_id,
            key=new_key,
            status=KeyStatus.ACTIVE,
            metadata={} if metadata is None else metadata,
        )
        return KeyRegistry(new_entries)

    def revoke_key(self, key_id: str) -> KeyRegistry:
        """Return a new immutable registry with a retired key marked ``revoked``."""
        if type(key_id) is not str or key_id not in self._entries:
            raise KeyRegistryError("Cannot revoke unknown key_id.")
        if self._entries[key_id].status is KeyStatus.ACTIVE:
            raise KeyRegistryError(
                "Cannot revoke the sole active key; rotate to a new active key first."
            )
        new_entries = dict(self._entries)
        target = new_entries[key_id]
        new_entries[key_id] = SigningKeyEntry(
            key_id=target.key_id,
            key=target.key,
            status=KeyStatus.REVOKED,
            metadata=target.metadata,
        )
        return KeyRegistry(new_entries)


@dataclass(frozen=True, init=False)
class SignedRecord:
    """Verified record envelope with deeply immutable internal snapshot storage.

    The verified payload is stored internally as a recursively frozen tree
    (``MappingProxyType`` / ``tuple`` / primitives). Reading ``.data`` returns
    a fresh detached ``dict`` copy on every access so caller mutations cannot
    alter the verified record associated with ``.signature``.
    """

    record_id: str
    schema_version: int
    key_id: str
    signature: str
    _data: Mapping[str, Any]

    def __init__(
        self,
        record_id: str,
        schema_version: int,
        key_id: str,
        signature: str,
        data: Mapping[str, Any],
    ) -> None:
        snapshot = _snapshot_json_value(data)
        if type(snapshot) is not dict:
            raise RecordValidationError("SignedRecord data must be a JSON object mapping.")
        object.__setattr__(self, "record_id", record_id)
        object.__setattr__(self, "schema_version", schema_version)
        object.__setattr__(self, "key_id", key_id)
        object.__setattr__(self, "signature", signature)
        object.__setattr__(self, "_data", _freeze_snapshot(snapshot))

    @property
    def data(self) -> dict[str, Any]:
        """Return a fresh defensive JSON-compatible copy of the verified data."""
        return _thaw_frozen_snapshot(self._data)

    def __repr__(self) -> str:
        return (
            f"SignedRecord(record_id={self.record_id!r}, "
            f"schema_version={self.schema_version!r}, "
            f"key_id={self.key_id!r}, signature=<redacted>, data=<redacted>)"
        )

    def to_envelope(self) -> dict[str, Any]:
        """Return a detached storage envelope dict."""
        return {
            "record_id": self.record_id,
            "schema_version": self.schema_version,
            "key_id": self.key_id,
            "signature": self.signature,
            "data": _thaw_frozen_snapshot(self._data),
        }


@runtime_checkable
class RecordStorage(Protocol):
    """Minimal storage adapter interface enforced by ``CryptographicIntegrityGate``.

    Persistent adapters (e.g., PostgreSQL, SQLite, DynamoDB, etcd) should
    implement ``compare_and_replace`` using a transaction or conditional write
    comparing the stored envelope before replacing it atomically.
    """

    def get(self, record_id: str) -> Mapping[str, Any] | None:
        """Fetch the raw stored envelope for *record_id*, or ``None`` if absent."""

    def put(self, record_id: str, envelope: Mapping[str, Any]) -> None:
        """Store *envelope* under *record_id*."""

    def compare_and_replace(
        self,
        record_id: str,
        *,
        expected: Mapping[str, Any],
        replacement: Mapping[str, Any],
    ) -> bool:
        """Atomically replace *record_id* iff current value equals *expected*."""

    def list_record_ids(self) -> tuple[str, ...]:
        """Return a tuple of currently stored record IDs."""


class InMemoryRecordStorage:
    """Thread-safe in-memory ``RecordStorage`` reference adapter.

    Educational single-process implementation only; not persistent and not
    shared across workers or hosts.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, dict[str, Any]] = {}

    def _safe_clone_envelope(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        cloned = dict(envelope)
        if type(cloned.get("data")) in (dict, MappingProxyType, list):
            try:
                cloned["data"] = _snapshot_json_value(cloned["data"])
            except RecordValidationError:
                # Allow storing untrusted/corrupted test records so the integrity
                # gate can prove it rejects them at read time.
                pass
        return cloned

    def get(self, record_id: str) -> Mapping[str, Any] | None:
        with self._lock:
            existing = self._records.get(record_id)
            if existing is None:
                return None
            return self._safe_clone_envelope(existing)

    def put(self, record_id: str, envelope: Mapping[str, Any]) -> None:
        with self._lock:
            self._records[record_id] = self._safe_clone_envelope(envelope)

    def compare_and_replace(
        self,
        record_id: str,
        *,
        expected: Mapping[str, Any],
        replacement: Mapping[str, Any],
    ) -> bool:
        with self._lock:
            current = self._records.get(record_id)
            if current is None:
                return False
            if current != dict(expected):
                return False
            self._records[record_id] = self._safe_clone_envelope(replacement)
            return True

    def list_record_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._records.keys())


class CryptographicIntegrityGate:
    """Verifies HMAC-SHA256 record integrity strictly at the storage boundary.

    Storage Access Boundary:
        Application components **must** read and write records exclusively
        through ``CryptographicIntegrityGate`` rather than calling the underlying
        ``RecordStorage`` adapter directly. Note that Python cannot prevent
        deliberate code that holds a reference to the raw adapter from bypassing
        this gate; enforcement is architectural.

    Audit Configuration (Optional):
        ``audit_logger`` is intentionally **optional** (defaults to ``None``).
        When omitted, integrity verification and key rules still fail closed
        (raising exceptions and never returning unverified data), **but** no
        tamper-evident audit trail or alerting is recorded for failures. When
        configured, every failure emits safe metadata via
        ``SecurityAuditLogger.record_event()``; any audit persistence failure
        raises ``AuditPersistenceError`` with the underlying cause chained
        (``__cause__``) and never returns unverified data.

    Concurrency & Consistency Semantics:
        ``write_record()``, ``read_verified_record()``, ``read_verified()``,
        ``rotate_key()``, ``revoke_key()``, and ``migrate_record()`` serialize
        end-to-end under ``self._lock`` (a single-process ``threading.RLock``).
        Each call observes one linearizable, consistent registry snapshot: a
        read that enters before rotation/revocation completes cleanly against
        the pre-mutation snapshot, and once ``revoke_key()`` or
        ``rotate_key(..., revoke_previous=True)`` returns, no subsequent read
        can succeed with that revoked key.
    """

    def __init__(
        self,
        storage: RecordStorage,
        key_registry: KeyRegistry,
        *,
        audit_logger: SecurityAuditLogger | None = None,
    ) -> None:
        if audit_logger is not None and not isinstance(audit_logger, SecurityAuditLogger):
            raise TypeError(
                "audit_logger must be a SecurityAuditLogger instance or None, "
                f"got {type(audit_logger).__name__}."
            )
        self._audit_logger = audit_logger

        if not isinstance(storage, RecordStorage):
            raise TypeError("storage must implement the RecordStorage protocol.")
        if not isinstance(key_registry, KeyRegistry):
            self._audit_failure(
                IntegrityFailureCategory.KEY_CONFIGURATION_FAILURE,
                record_id=None,
                key_id=None,
                correlation_id=None,
            )
            raise KeyRegistryError("key_registry must be a KeyRegistry instance.")

        self._storage = storage
        self._registry = key_registry
        self._lock = threading.RLock()

    def __repr__(self) -> str:
        return "CryptographicIntegrityGate(<redacted>)"

    @property
    def registry(self) -> KeyRegistry:
        """Return the current immutable ``KeyRegistry`` snapshot."""
        with self._lock:
            return self._registry

    def _validate_expected_schema_version(
        self,
        expected_schema_version: object,
        *,
        record_id: str | None,
        correlation_id: str | None,
    ) -> int | None:
        """Validate optional expected_schema_version fail-closed with auditing."""
        if expected_schema_version is None:
            return None
        try:
            return _validate_schema_version(expected_schema_version)
        except RecordValidationError as exc:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=record_id,
                key_id=None,
                correlation_id=correlation_id,
            )
            raise RecordValidationError(
                "expected_schema_version must be an exact int in "
                f"[1, {_MAX_SCHEMA_VERSION}]."
            ) from exc

    def _audit_failure(
        self,
        category: IntegrityFailureCategory,
        *,
        record_id: str | None,
        key_id: str | None,
        correlation_id: str | None,
    ) -> None:
        """Emit safe failure metadata to ``SecurityAuditLogger``; fail closed on error."""
        if self._audit_logger is None:
            return

        details: dict[str, Any] = {
            "failure_category": category.value,
            "timestamp": _utc_timestamp(),
        }
        if record_id is not None and _is_safe_identifier(record_id):
            details["record_id"] = record_id
        if key_id is not None and _is_safe_identifier(key_id):
            details["key_id"] = key_id
        if correlation_id is not None and _is_safe_identifier(correlation_id):
            details["correlation_id"] = correlation_id

        try:
            self._audit_logger.record_event(
                event_type="integrity_gate_failure",
                severity="CRITICAL",
                outcome="failure",
                details=details,
            )
        except (AuditError, Exception) as exc:
            raise AuditPersistenceError(
                "Failed to persist integrity gate failure audit event; failing closed.",
                category=IntegrityFailureCategory.AUDIT_FAILURE,
            ) from exc

    def _verify_envelope_unlocked(
        self,
        requested_record_id: str,
        raw_envelope: object,
        *,
        expected_schema_version: int | None,
        correlation_id: str | None,
        registry: KeyRegistry,
    ) -> tuple[SignedRecord, dict[str, Any]]:
        safe_corr = correlation_id if _is_safe_identifier(correlation_id) else None

        if type(raw_envelope) not in (dict, MappingProxyType):
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                key_id=None,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored record envelope must be a mapping.",
                category=IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                correlation_id=safe_corr,
            )

        # Snapshot top-level envelope immediately so concurrent mutation cannot
        # swap fields between format checks, HMAC calculation, and return.
        envelope_snapshot = dict(raw_envelope.items())
        envelope_keys = set(envelope_snapshot.keys())
        if envelope_keys != _REQUIRED_ENVELOPE_FIELDS:
            raw_key_id = envelope_snapshot.get("key_id")
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                key_id=raw_key_id if _is_safe_identifier(raw_key_id) else None,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored record envelope has missing or unexpected fields.",
                category=IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                key_id=raw_key_id if _is_safe_identifier(raw_key_id) else None,
                correlation_id=safe_corr,
            )

        stored_record_id = envelope_snapshot["record_id"]
        raw_key_id = envelope_snapshot["key_id"]
        safe_key_id = raw_key_id if _is_safe_identifier(raw_key_id) else None

        if not _is_safe_identifier(stored_record_id) or stored_record_id != requested_record_id:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_RECORD,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored record_id does not match requested record_id.",
                category=IntegrityFailureCategory.INVALID_RECORD,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )

        try:
            schema_version = _validate_schema_version(envelope_snapshot["schema_version"])
        except RecordValidationError as exc:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored schema_version is invalid.",
                category=IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            ) from exc

        if expected_schema_version is not None and schema_version != expected_schema_version:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_RECORD,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored schema_version does not match expected schema_version.",
                category=IntegrityFailureCategory.INVALID_RECORD,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )

        if safe_key_id is None:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                key_id=None,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored key_id is missing or malformed.",
                category=IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                correlation_id=safe_corr,
            )

        try:
            normalized_sig = _normalize_signature(envelope_snapshot["signature"])
        except RecordIntegrityError:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored signature format is invalid.",
                category=IntegrityFailureCategory.INVALID_FORMAT,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            ) from None

        try:
            key_entry = registry._get_verification_key_entry(
                safe_key_id,
                record_id=requested_record_id,
                correlation_id=safe_corr,
            )
        except RecordIntegrityError as exc:
            self._audit_failure(
                exc.category,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )
            raise

        raw_data = envelope_snapshot["data"]
        if type(raw_data) not in (dict, MappingProxyType):
            self._audit_failure(
                IntegrityFailureCategory.INVALID_RECORD,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored record data must be a JSON object mapping.",
                category=IntegrityFailureCategory.INVALID_RECORD,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )

        try:
            verified_snapshot = _snapshot_json_value(raw_data)
            payload_bytes = _canonical_signed_payload(
                record_id=stored_record_id,
                schema_version=schema_version,
                data_snapshot=verified_snapshot,
            )
        except RecordValidationError as exc:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_RECORD,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Stored record data is invalid or non-JSON-compatible.",
                category=IntegrityFailureCategory.INVALID_RECORD,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            ) from exc

        expected_sig = _compute_hmac_hex(key_entry.key, payload_bytes)
        if not hmac.compare_digest(expected_sig, normalized_sig):
            self._audit_failure(
                IntegrityFailureCategory.INVALID_SIGNATURE,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Record HMAC verification failed.",
                category=IntegrityFailureCategory.INVALID_SIGNATURE,
                record_id=requested_record_id,
                key_id=safe_key_id,
                correlation_id=safe_corr,
            )

        # Build a separate detached copy from the EXACT verified snapshot.
        cas_expected = {
            "record_id": stored_record_id,
            "schema_version": schema_version,
            "key_id": safe_key_id,
            "signature": envelope_snapshot["signature"],
            "data": _snapshot_json_value(verified_snapshot),
        }
        verified_record = SignedRecord(
            record_id=stored_record_id,
            schema_version=schema_version,
            key_id=safe_key_id,
            signature=normalized_sig,
            data=_snapshot_json_value(verified_snapshot),
        )
        return verified_record, cas_expected

    def write_record(
        self,
        record_id: str,
        data: Mapping[str, Any],
        *,
        schema_version: int = 1,
        correlation_id: str | None = None,
    ) -> SignedRecord:
        """Validate, sign with the sole active key, and store a new record."""
        safe_corr = correlation_id if _is_safe_identifier(correlation_id) else None
        try:
            validated_id = validate_identifier(record_id, field_name="record_id")
            validated_version = _validate_schema_version(schema_version)
        except (TypeError, ValueError, RecordValidationError) as exc:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=None,
                key_id=None,
                correlation_id=safe_corr,
            )
            raise RecordValidationError(str(exc)) from exc

        if type(data) not in (dict, MappingProxyType):
            self._audit_failure(
                IntegrityFailureCategory.INVALID_RECORD,
                record_id=validated_id,
                key_id=None,
                correlation_id=safe_corr,
            )
            raise RecordValidationError("Record data must be a JSON object mapping.")

        try:
            snapshot = _snapshot_json_value(data)
            payload_bytes = _canonical_signed_payload(
                record_id=validated_id,
                schema_version=validated_version,
                data_snapshot=snapshot,
            )
        except RecordValidationError:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_RECORD,
                record_id=validated_id,
                key_id=None,
                correlation_id=safe_corr,
            )
            raise

        with self._lock:
            active_entry = self._registry._active_signing_key()
            signature = _compute_hmac_hex(active_entry.key, payload_bytes)
            signed_record = SignedRecord(
                record_id=validated_id,
                schema_version=validated_version,
                key_id=active_entry.key_id,
                signature=signature,
                data=_snapshot_json_value(snapshot),
            )
            try:
                self._storage.put(validated_id, signed_record.to_envelope())
            except Exception as exc:
                raise StorageIntegrityError("Failed to store signed record.") from exc

        return SignedRecord(
            record_id=signed_record.record_id,
            schema_version=signed_record.schema_version,
            key_id=signed_record.key_id,
            signature=signed_record.signature,
            data=_snapshot_json_value(snapshot),
        )

    def read_verified_record(
        self,
        record_id: str,
        *,
        expected_schema_version: int | None = None,
        correlation_id: str | None = None,
    ) -> SignedRecord:
        """Fetch *record_id* from storage, verify HMAC, and return defensive copy."""
        safe_corr = correlation_id if _is_safe_identifier(correlation_id) else None
        try:
            validated_id = validate_identifier(record_id, field_name="record_id")
        except (TypeError, ValueError) as exc:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=None,
                key_id=None,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Requested record_id is invalid.",
                category=IntegrityFailureCategory.INVALID_FORMAT,
                correlation_id=safe_corr,
            ) from exc

        validated_expected_version = self._validate_expected_schema_version(
            expected_schema_version,
            record_id=validated_id,
            correlation_id=safe_corr,
        )

        with self._lock:
            registry = self._registry
            try:
                raw_envelope = self._storage.get(validated_id)
            except Exception as exc:
                raise StorageIntegrityError("Failed to fetch record from storage.") from exc

            if raw_envelope is None:
                raise RecordNotFoundError(f"Record '{validated_id}' not found.")

            verified_record, _ = self._verify_envelope_unlocked(
                validated_id,
                raw_envelope,
                expected_schema_version=validated_expected_version,
                correlation_id=safe_corr,
                registry=registry,
            )
            return verified_record

    def read_verified(
        self,
        record_id: str,
        *,
        expected_schema_version: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Fetch, verify, and return a defensive copy of the verified record data."""
        return self.read_verified_record(
            record_id,
            expected_schema_version=expected_schema_version,
            correlation_id=correlation_id,
        ).data

    def rotate_key(
        self,
        new_key_id: str,
        new_key: bytes,
        *,
        metadata: Mapping[str, Any] | None = None,
        revoke_previous: bool = False,
        correlation_id: str | None = None,
    ) -> KeyRegistry:
        """Atomically rotate the active signing key inside the gate."""
        safe_corr = correlation_id if _is_safe_identifier(correlation_id) else None
        with self._lock:
            try:
                updated = self._registry.rotate_active_key(
                    new_key_id,
                    new_key,
                    metadata=metadata,
                    revoke_previous=revoke_previous,
                )
            except KeyRegistryError:
                self._audit_failure(
                    IntegrityFailureCategory.KEY_CONFIGURATION_FAILURE,
                    record_id=None,
                    key_id=new_key_id if _is_safe_identifier(new_key_id) else None,
                    correlation_id=safe_corr,
                )
                raise
            self._registry = updated
            return updated

    def revoke_key(
        self,
        key_id: str,
        *,
        correlation_id: str | None = None,
    ) -> KeyRegistry:
        """Atomically revoke a non-active key inside the gate."""
        safe_corr = correlation_id if _is_safe_identifier(correlation_id) else None
        with self._lock:
            try:
                updated = self._registry.revoke_key(key_id)
            except KeyRegistryError:
                self._audit_failure(
                    IntegrityFailureCategory.KEY_CONFIGURATION_FAILURE,
                    record_id=None,
                    key_id=key_id if _is_safe_identifier(key_id) else None,
                    correlation_id=safe_corr,
                )
                raise
            self._registry = updated
            return updated

    def migrate_record(
        self,
        record_id: str,
        *,
        expected_schema_version: int | None = None,
        correlation_id: str | None = None,
    ) -> SignedRecord:
        """Verify an existing stored record and atomically re-sign under the active key.

        Handles valid empty records (``{}``) properly. Leaves original storage
        completely untouched on verification failure, signing failure, or CAS
        conflict.
        """
        safe_corr = correlation_id if _is_safe_identifier(correlation_id) else None
        try:
            validated_id = validate_identifier(record_id, field_name="record_id")
        except (TypeError, ValueError) as exc:
            self._audit_failure(
                IntegrityFailureCategory.INVALID_FORMAT,
                record_id=None,
                key_id=None,
                correlation_id=safe_corr,
            )
            raise RecordIntegrityError(
                "Requested record_id is invalid.",
                category=IntegrityFailureCategory.INVALID_FORMAT,
                correlation_id=safe_corr,
            ) from exc

        validated_expected_version = self._validate_expected_schema_version(
            expected_schema_version,
            record_id=validated_id,
            correlation_id=safe_corr,
        )

        with self._lock:
            registry = self._registry
            try:
                raw_envelope = self._storage.get(validated_id)
            except Exception as exc:
                raise StorageIntegrityError("Failed to fetch record from storage.") from exc

            if raw_envelope is None:
                raise RecordNotFoundError(f"Record '{validated_id}' not found.")

            # Step 1: Strictly verify old record before computing any new signature.
            verified_record, cas_expected = self._verify_envelope_unlocked(
                validated_id,
                raw_envelope,
                expected_schema_version=validated_expected_version,
                correlation_id=safe_corr,
                registry=registry,
            )

            active_entry = registry._active_signing_key()
            if verified_record.key_id == active_entry.key_id:
                return verified_record

            # Step 2: Re-sign exact verified snapshot with active key.
            payload_bytes = _canonical_signed_payload(
                record_id=verified_record.record_id,
                schema_version=verified_record.schema_version,
                data_snapshot=verified_record.data,
            )
            new_sig = _compute_hmac_hex(active_entry.key, payload_bytes)
            migrated_record = SignedRecord(
                record_id=verified_record.record_id,
                schema_version=verified_record.schema_version,
                key_id=active_entry.key_id,
                signature=new_sig,
                data=_snapshot_json_value(verified_record.data),
            )

            # Step 3: Atomic compare-and-replace so failed/raced writes leave storage intact.
            try:
                replaced = self._storage.compare_and_replace(
                    validated_id,
                    expected=cas_expected,
                    replacement=migrated_record.to_envelope(),
                )
            except Exception as exc:
                raise StorageIntegrityError(
                    "Atomic storage replacement failed during record migration."
                ) from exc

            if not replaced:
                raise StorageIntegrityError(
                    "Atomic storage replacement conflicted with a concurrent update."
                )

            return SignedRecord(
                record_id=migrated_record.record_id,
                schema_version=migrated_record.schema_version,
                key_id=migrated_record.key_id,
                signature=migrated_record.signature,
                data=_snapshot_json_value(verified_record.data),
            )
