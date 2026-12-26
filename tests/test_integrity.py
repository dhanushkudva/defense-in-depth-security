"""Comprehensive tests for the Cryptographic Integrity Gate layer."""

from __future__ import annotations

from collections.abc import Mapping
import json
import secrets
import threading
from types import MappingProxyType
from typing import Any
from unittest.mock import patch

import pytest

from security import (
    AuditError,
    AuditPersistenceError,
    CryptographicIntegrityGate,
    InMemoryRecordStorage,
    IntegrityFailureCategory,
    KeyRegistry,
    KeyRegistryError,
    KeyStatus,
    RecordIntegrityError,
    RecordNotFoundError,
    RecordStorage,
    RecordValidationError,
    SecurityAuditLogger,
    SignedRecord,
    SigningKeyEntry,
    StorageIntegrityError,
)


def _key() -> bytes:
    return secrets.token_bytes(32)


def _make_registry(
    *,
    active_id: str = "k-2026-01",
    active_key: bytes | None = None,
    retired: Mapping[str, bytes] | None = None,
    revoked: Mapping[str, bytes] | None = None,
) -> KeyRegistry:
    entries: dict[str, dict[str, Any]] = {
        active_id: {
            "key": _key() if active_key is None else active_key,
            "status": "active",
            "metadata": {"owner": "integrity-service", "nested": {"tier": 1}},
        }
    }
    for k_id, k_bytes in (retired or {}).items():
        entries[k_id] = {"key": k_bytes, "status": "retired"}
    for k_id, k_bytes in (revoked or {}).items():
        entries[k_id] = {"key": k_bytes, "status": "revoked"}
    return KeyRegistry(entries)


def test_valid_record_retrieval_and_uppercase_signature_normalization() -> None:
    """Valid records verify cleanly and uppercase 64-hex signatures normalize."""
    storage = InMemoryRecordStorage()
    assert isinstance(storage, RecordStorage)
    audit = SecurityAuditLogger(hmac_key=_key())
    registry = _make_registry()
    gate = CryptographicIntegrityGate(storage, registry, audit_logger=audit)

    payload = {"user": "alice", "roles": ["admin"], "nested": {"active": True, "score": 1.5}}
    written = gate.write_record("rec-001", payload, schema_version=2, correlation_id="corr-1")
    assert written.record_id == "rec-001"
    assert written.schema_version == 2
    assert written.key_id == "k-2026-01"
    assert len(written.signature) == 64 and written.signature == written.signature.lower()

    # Store uppercase hex signature to confirm consistent normalization before compare_digest.
    raw = storage.get("rec-001")
    assert raw is not None
    upper_env = dict(raw)
    upper_env["signature"] = upper_env["signature"].upper()
    storage.put("rec-001", upper_env)

    fetched = gate.read_verified("rec-001", expected_schema_version=2, correlation_id="corr-2")
    assert fetched == payload
    assert audit.get_records() == []


def test_valid_empty_dict_retrieval() -> None:
    """Valid empty dictionary records ({}) sign, verify, and return {}."""
    storage = InMemoryRecordStorage()
    gate = CryptographicIntegrityGate(storage, _make_registry())

    gate.write_record("empty-rec", {})
    assert gate.read_verified("empty-rec") == {}
    rec = gate.read_verified_record("empty-rec")
    assert rec.data == {}


def test_invalid_signature_rejected_and_audited() -> None:
    """Tampered payload or flipped signature fails with INVALID_SIGNATURE."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    gate = CryptographicIntegrityGate(storage, _make_registry(), audit_logger=audit)

    gate.write_record("rec-sig", {"amount": 100}, correlation_id="corr-sig")
    raw = dict(storage.get("rec-sig") or {})
    raw["data"] = {"amount": 999999}  # Tampered behind the gate's back.
    storage.put("rec-sig", raw)

    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("rec-sig", correlation_id="corr-sig")

    assert exc_info.value.category is IntegrityFailureCategory.INVALID_SIGNATURE
    assert "999999" not in str(exc_info.value)
    records = audit.get_records()
    assert len(records) == 1
    assert records[0]["severity"] == "CRITICAL"
    assert records[0]["details"]["failure_category"] == "INVALID_SIGNATURE"
    assert records[0]["details"]["record_id"] == "rec-sig"
    assert records[0]["details"]["key_id"] == "k-2026-01"
    assert records[0]["details"]["correlation_id"] == "corr-sig"


@pytest.mark.parametrize(
    "bad_sig",
    [
        "",
        "abcd",
        "z" * 64,
        "a" * 63,
        "a" * 65,
        " " + "a" * 64,
        "sha256=" + "a" * 64,
        None,
        12345,
    ],
)
def test_malformed_and_non_hex_signature_rejected(bad_sig: Any) -> None:
    """Malformed, non-hex, wrong-length, prefixed, or non-str signatures fail closed."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    gate = CryptographicIntegrityGate(storage, _make_registry(), audit_logger=audit)

    gate.write_record("rec-bad-sig", {"secret_value": "never-expose"})
    raw = dict(storage.get("rec-bad-sig") or {})
    raw["signature"] = bad_sig
    storage.put("rec-bad-sig", raw)

    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("rec-bad-sig")
    assert exc_info.value.category is IntegrityFailureCategory.INVALID_FORMAT
    assert "never-expose" not in str(exc_info.value)
    assert audit.get_records()[-1]["details"]["failure_category"] == "INVALID_FORMAT"


def test_unknown_key_rejected() -> None:
    """Records referencing an unregistered key fail with UNKNOWN_KEY."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    old_gate = CryptographicIntegrityGate(storage, _make_registry(active_id="k-unknown"))
    old_gate.write_record("rec-unk", {"v": 1})

    gate = CryptographicIntegrityGate(storage, _make_registry(active_id="k-active"), audit_logger=audit)
    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("rec-unk")
    assert exc_info.value.category is IntegrityFailureCategory.UNKNOWN_KEY
    assert audit.get_records()[-1]["details"]["failure_category"] == "UNKNOWN_KEY"
    assert audit.get_records()[-1]["details"]["key_id"] == "k-unknown"


def test_revoked_key_rejected_for_verify_and_sign() -> None:
    """Revoked keys must never verify existing records or sign new records."""
    k_revoked = _key()
    k_active = _key()
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())

    signer_gate = CryptographicIntegrityGate(storage, _make_registry(active_id="k-old", active_key=k_revoked))
    signer_gate.write_record("rec-rev", {"data": "sensitive"})

    rev_registry = _make_registry(
        active_id="k-new",
        active_key=k_active,
        revoked={"k-old": k_revoked},
    )
    gate = CryptographicIntegrityGate(storage, rev_registry, audit_logger=audit)

    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("rec-rev")
    assert exc_info.value.category is IntegrityFailureCategory.REVOKED_KEY
    assert audit.get_records()[-1]["details"]["failure_category"] == "REVOKED_KEY"

    # Cannot revoke the sole active key.
    with pytest.raises(KeyRegistryError):
        gate.revoke_key("k-new")
    assert audit.get_records()[-1]["details"]["failure_category"] == "KEY_CONFIGURATION_FAILURE"


def test_retired_key_verifies_old_record_but_only_active_signs() -> None:
    """Retired keys verify legacy records; new writes always use the active key."""
    k_old = _key()
    k_new = _key()
    storage = InMemoryRecordStorage()

    gate_v1 = CryptographicIntegrityGate(storage, _make_registry(active_id="k-1", active_key=k_old))
    gate_v1.write_record("legacy", {"msg": "hello"})

    gate_v2 = CryptographicIntegrityGate(
        storage,
        _make_registry(active_id="k-2", active_key=k_new, retired={"k-1": k_old}),
    )
    assert gate_v2.read_verified("legacy") == {"msg": "hello"}

    new_rec = gate_v2.write_record("fresh", {"msg": "world"})
    assert new_rec.key_id == "k-2"
    assert gate_v2.read_verified("fresh") == {"msg": "world"}


def test_exactly_one_active_key_and_config_validation() -> None:
    """Registry enforces non-empty, exact types, >=32-byte keys, valid statuses, and 1 active key."""
    with pytest.raises(KeyRegistryError):
        KeyRegistry({})

    # 0 active keys.
    with pytest.raises(KeyRegistryError, match="exactly one active"):
        KeyRegistry({"k1": {"key": _key(), "status": "retired"}})

    # 2 active keys.
    with pytest.raises(KeyRegistryError, match="exactly one active"):
        KeyRegistry(
            {
                "k1": {"key": _key(), "status": "active"},
                "k2": {"key": _key(), "status": "active"},
            }
        )

    # Invalid status.
    with pytest.raises(KeyRegistryError):
        KeyRegistry({"k1": {"key": _key(), "status": "deprecated"}})

    # Short key (< 32 bytes).
    with pytest.raises(KeyRegistryError):
        KeyRegistry({"k1": {"key": b"too-short", "status": "active"}})

    # Mutable / non-bytes key.
    with pytest.raises(KeyRegistryError):
        KeyRegistry({"k1": {"key": bytearray(32), "status": "active"}})  # type: ignore[dict-item]

    # Unexpected field in config dict.
    with pytest.raises(KeyRegistryError):
        KeyRegistry({"k1": {"key": _key(), "status": "active", "extra": 1}})

    # Mismatched SigningKeyEntry.key_id.
    entry = SigningKeyEntry(key_id="k-other", key=_key(), status=KeyStatus.ACTIVE)
    with pytest.raises(KeyRegistryError):
        KeyRegistry({"k1": entry})


def test_registry_mutation_after_init_has_no_effect() -> None:
    """Mutating caller dicts or nested metadata cannot alter the internal registry."""
    raw_meta = {"nested": {"items": [1, 2]}}
    raw_entries: dict[str, dict[str, Any]] = {
        "k1": {"key": _key(), "status": "active", "metadata": raw_meta}
    }
    registry = KeyRegistry(raw_entries)

    # Mutate caller-owned containers after construction.
    raw_meta["nested"]["items"].append(999)
    raw_entries["k2"] = {"key": _key(), "status": "active"}

    assert registry.key_ids() == frozenset({"k1"})
    stored_meta = registry.active_key().metadata
    assert isinstance(stored_meta, MappingProxyType)
    assert isinstance(stored_meta["nested"], MappingProxyType)
    assert stored_meta["nested"]["items"] == (1, 2)

    with pytest.raises(TypeError):
        registry._entries["k3"] = registry.active_key()  # type: ignore[index]
    with pytest.raises(TypeError):
        stored_meta["owner"] = "attacker"  # type: ignore[index]


def test_record_substitution_and_record_id_mismatch_rejected() -> None:
    """Swapping a validly signed envelope under a different record_id fails."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    gate = CryptographicIntegrityGate(storage, _make_registry(), audit_logger=audit)

    gate.write_record("rec-a", {"owner": "alice"})
    gate.write_record("rec-b", {"owner": "bob"})

    # Substitute rec-b's validly signed envelope into slot rec-a.
    env_b = storage.get("rec-b")
    assert env_b is not None
    storage.put("rec-a", env_b)

    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("rec-a")
    assert exc_info.value.category is IntegrityFailureCategory.INVALID_RECORD
    assert "bob" not in str(exc_info.value)
    assert audit.get_records()[-1]["details"]["failure_category"] == "INVALID_RECORD"


def test_schema_version_mismatch_rejected() -> None:
    """Valid record with a different schema_version than expected is rejected."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    gate = CryptographicIntegrityGate(storage, _make_registry(), audit_logger=audit)

    gate.write_record("rec-v1", {"x": 1}, schema_version=1)
    assert gate.read_verified("rec-v1", expected_schema_version=1) == {"x": 1}

    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("rec-v1", expected_schema_version=2)
    assert exc_info.value.category is IntegrityFailureCategory.INVALID_RECORD
    assert audit.get_records()[-1]["details"]["failure_category"] == "INVALID_RECORD"


def test_unsupported_data_types_and_non_finite_numbers_rejected() -> None:
    """Unsupported Python types, non-str keys, cycles, and NaN/Inf fail closed."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    gate = CryptographicIntegrityGate(storage, _make_registry(), audit_logger=audit)

    class EvilInt(int):
        pass

    bad_payloads: list[dict[str, Any]] = [
        {"obj": object()},
        {"bytes": b"raw"},
        {"set": {1, 2}},
        {"tup": (1, 2)},
        {"sub": EvilInt(1)},
        {1: "non-string-key"},  # type: ignore[dict-item]
        {"nan": float("nan")},
        {"inf": float("inf")},
        {"ninf": float("-inf")},
    ]
    for idx, bad in enumerate(bad_payloads):
        with pytest.raises(RecordValidationError):
            gate.write_record(f"bad-{idx}", bad)

    # Cyclic dict rejected.
    cyclic: dict[str, Any] = {}
    cyclic["self"] = cyclic
    with pytest.raises(RecordValidationError):
        gate.write_record("bad-cycle", cyclic)

    # Tampered storage containing NaN or object() also rejected on read.
    gate.write_record("stored-bad", {"ok": True})
    tampered = dict(storage.get("stored-bad") or {})
    tampered["data"] = {"val": float("nan")}
    storage.put("stored-bad", tampered)
    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("stored-bad")
    assert exc_info.value.category is IntegrityFailureCategory.INVALID_RECORD


def test_source_mutation_after_write_and_retrieval_isolated() -> None:
    """Mutating caller input or returned dicts never affects stored/verified data."""
    storage = InMemoryRecordStorage()
    gate = CryptographicIntegrityGate(storage, _make_registry())

    source = {"items": ["a", "b"], "nested": {"k": 1}}
    gate.write_record("iso", source)
    source["items"].append("MUTATED")
    source["nested"]["k"] = 999

    returned = gate.read_verified("iso")
    assert returned == {"items": ["a", "b"], "nested": {"k": 1}}

    returned["items"].append("CLIENT_MUTATION")
    assert gate.read_verified("iso") == {"items": ["a", "b"], "nested": {"k": 1}}


def test_storage_boundary_enforcement_and_concurrent_mutation_snapshot() -> None:
    """Gate fetches directly from storage and returns exact verified snapshot."""
    storage = InMemoryRecordStorage()
    gate = CryptographicIntegrityGate(storage, _make_registry())
    gate.write_record("boundary", {"balance": 50})

    # Application only supplies record_id; missing record raises RecordNotFoundError.
    with pytest.raises(RecordNotFoundError):
        gate.read_verified("does-not-exist")

    # Simulate an attacker mutating the dict returned by storage right during HMAC check.
    live_data = {"balance": 50}
    raw_env = dict(storage.get("boundary") or {})
    raw_env["data"] = live_data

    class MutatingOnReadStorage:
        def get(self, record_id: str) -> Mapping[str, Any] | None:
            return raw_env if record_id == "boundary" else None

        def put(self, record_id: str, envelope: Mapping[str, Any]) -> None:
            storage.put(record_id, envelope)

        def compare_and_replace(
            self,
            record_id: str,
            *,
            expected: Mapping[str, Any],
            replacement: Mapping[str, Any],
        ) -> bool:
            return storage.compare_and_replace(
                record_id, expected=expected, replacement=replacement
            )

        def list_record_ids(self) -> tuple[str, ...]:
            return storage.list_record_ids()

    boundary_gate = CryptographicIntegrityGate(MutatingOnReadStorage(), gate.registry)

    import hmac as _hmac

    orig_compare_digest = _hmac.compare_digest

    def mutate_during_verify(a: Any, b: Any) -> bool:
        live_data["balance"] = 9_999_999  # Mutate underlying dict mid-verification.
        return orig_compare_digest(a, b)

    with patch("security.layers.integrity.hmac.compare_digest", side_effect=mutate_during_verify):
        verified = boundary_gate.read_verified("boundary")

    # Gate returned the exact verified snapshot (50), NOT the mutated live dict (9_999_999).
    assert verified == {"balance": 50}


def test_audit_logger_failure_fails_closed() -> None:
    """When audit_logger fails to persist a failure event, gate raises AuditPersistenceError."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    gate = CryptographicIntegrityGate(storage, _make_registry(), audit_logger=audit)

    gate.write_record("rec-af", {"secret": "must-not-leak"})
    raw = dict(storage.get("rec-af") or {})
    raw["data"] = {"secret": "tampered-must-not-leak"}
    storage.put("rec-af", raw)

    with patch.object(audit, "record_event", side_effect=AuditError("disk full")):
        with pytest.raises(AuditPersistenceError) as exc_info:
            gate.read_verified("rec-af")

    assert exc_info.value.category is IntegrityFailureCategory.AUDIT_FAILURE
    assert "tampered-must-not-leak" not in str(exc_info.value)


def test_empty_record_migration_and_failure_leaves_storage_unchanged() -> None:
    """Empty {} records migrate cleanly; failed migration never mutates storage."""
    k1, k2 = _key(), _key()
    storage = InMemoryRecordStorage()
    gate = CryptographicIntegrityGate(storage, _make_registry(active_id="k1", active_key=k1))

    gate.write_record("empty-mig", {})
    gate.write_record("tampered-mig", {"ok": True})
    bad_env = dict(storage.get("tampered-mig") or {})
    bad_env["data"] = {"ok": False}
    storage.put("tampered-mig", bad_env)
    before_bad = storage.get("tampered-mig")

    gate.rotate_key("k2", k2, revoke_previous=False)

    migrated = gate.migrate_record("empty-mig")
    assert migrated.key_id == "k2"
    assert migrated.data == {}
    assert gate.read_verified("empty-mig") == {}
    assert (storage.get("empty-mig") or {})["key_id"] == "k2"

    # Failed migration leaves original tampered record untouched.
    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.migrate_record("tampered-mig")
    assert exc_info.value.category is IntegrityFailureCategory.INVALID_SIGNATURE
    assert storage.get("tampered-mig") == before_bad


def test_atomic_storage_replacement_failure() -> None:
    """CAS conflict or exception raises StorageIntegrityError and leaves original record intact."""
    k1, k2 = _key(), _key()
    storage = InMemoryRecordStorage()
    gate = CryptographicIntegrityGate(storage, _make_registry(active_id="k1", active_key=k1))
    gate.write_record("cas-rec", {"v": 1})
    original = storage.get("cas-rec")
    gate.rotate_key("k2", k2)

    with patch.object(storage, "compare_and_replace", return_value=False):
        with pytest.raises(StorageIntegrityError, match="conflicted"):
            gate.migrate_record("cas-rec")
    assert storage.get("cas-rec") == original

    with patch.object(storage, "compare_and_replace", side_effect=RuntimeError("db down")):
        with pytest.raises(StorageIntegrityError, match="failed"):
            gate.migrate_record("cas-rec")
    assert storage.get("cas-rec") == original


def test_concurrent_verification_and_key_rotation() -> None:
    """Concurrent writes, reads, rotations, and migrations maintain invariants."""
    storage = InMemoryRecordStorage()
    gate = CryptographicIntegrityGate(storage, _make_registry(active_id="k0", active_key=_key()))
    for i in range(10):
        gate.write_record(f"rec-{i}", {"idx": i, "tag": "ok"})

    barrier = threading.Barrier(6)
    errors: list[Exception] = []

    def reader() -> None:
        try:
            barrier.wait()
            for i in range(20):
                idx = i % 10
                data = gate.read_verified(f"rec-{idx}")
                assert data == {"idx": idx, "tag": "ok"}
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    def rotator() -> None:
        try:
            barrier.wait()
            for step in range(1, 4):
                gate.rotate_key(f"k{step}", _key(), revoke_previous=False)
                for i in range(10):
                    migrated = gate.migrate_record(f"rec-{i}")
                    assert migrated.data == {"idx": i, "tag": "ok"}
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=reader) for _ in range(5)] + [
        threading.Thread(target=rotator)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
        assert not t.is_alive()

    assert not errors
    assert gate.registry.active_key_id == "k3"


def test_no_secret_leakage_in_repr_exceptions_or_audit_logs() -> None:
    """Raw keys, signatures, and record payloads never appear in repr, errors, or audit logs."""
    secret_key = b"SUPER_SECRET_KEY_MATERIAL_32_BYTES!!"
    secret_value = "TOP_SECRET_RECORD_PAYLOAD_VALUE"
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    registry = _make_registry(active_id="k-sec", active_key=secret_key)
    gate = CryptographicIntegrityGate(storage, registry, audit_logger=audit)

    signed = gate.write_record("rec-sec", {"confidential": secret_value})

    for text in (repr(registry), repr(registry.active_key()), repr(signed), repr(gate)):
        assert secret_key.decode("ascii") not in text
        assert signed.signature not in text
        assert secret_value not in text

    # Tamper and trigger audit log.
    raw = dict(storage.get("rec-sec") or {})
    raw["data"] = {"confidential": secret_value + "_TAMPERED"}
    storage.put("rec-sec", raw)

    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("rec-sec", correlation_id="corr-sec")

    exc_str = str(exc_info.value)
    audit_dump = json.dumps(audit.get_records())
    for forbidden in (
        secret_key.decode("ascii"),
        signed.signature,
        signed.signature.upper(),
        secret_value,
        "_TAMPERED",
    ):
        assert forbidden not in exc_str
        assert forbidden not in audit_dump


def test_key_registry_blocks_internal_attribute_reassignment_and_deletion() -> None:
    """KeyRegistry rejects reassigning, creating, or deleting internal attributes."""
    secret_key = b"IMMUTABLE_REGISTRY_SECRET_KEY_32!!"
    registry = _make_registry(active_id="k-imm", active_key=secret_key)
    original_entries = registry._entries
    original_active_id = registry.active_key_id

    for attempt in (
        lambda: setattr(registry, "_entries", {}),
        lambda: setattr(registry, "_active_key_id", "k-evil"),
        lambda: setattr(registry, "_initialized", False),
        lambda: setattr(registry, "active_key_id", "k-evil"),
        lambda: setattr(registry, "injected_attr", 123),
        lambda: delattr(registry, "_entries"),
        lambda: delattr(registry, "_active_key_id"),
    ):
        with pytest.raises(AttributeError, match="immutable"):
            attempt()

    # Underlying MappingProxyType and frozen SigningKeyEntry remain intact.
    with pytest.raises(TypeError):
        registry._entries["k-x"] = registry.active_key()  # type: ignore[index]
    with pytest.raises(AttributeError):
        registry.active_key().status = KeyStatus.REVOKED  # type: ignore[misc]

    assert registry._entries is original_entries
    assert registry.active_key_id == original_active_id
    assert secret_key.decode("ascii") not in repr(registry)


def test_deterministic_read_and_revocation_serialization() -> None:
    """Reads serialize end-to-end with key revocation under the gate RLock."""
    k1 = _key()
    k2 = _key()
    backing = InMemoryRecordStorage()
    entered_get = threading.Event()
    release_get = threading.Event()
    revoke_finished = threading.Event()
    first_get = True

    class GateControlledStorage:
        def get(self, record_id: str) -> Mapping[str, Any] | None:
            nonlocal first_get
            if first_get:
                first_get = False
                entered_get.set()
                assert release_get.wait(timeout=5.0)
            return backing.get(record_id)

        def put(self, record_id: str, envelope: Mapping[str, Any]) -> None:
            backing.put(record_id, envelope)

        def compare_and_replace(
            self,
            record_id: str,
            *,
            expected: Mapping[str, Any],
            replacement: Mapping[str, Any],
        ) -> bool:
            return backing.compare_and_replace(
                record_id, expected=expected, replacement=replacement
            )

        def list_record_ids(self) -> tuple[str, ...]:
            return backing.list_record_ids()

    gate = CryptographicIntegrityGate(
        GateControlledStorage(),
        _make_registry(active_id="k1", active_key=k1),
    )
    gate.write_record("det-rec", {"state": "consistent"})

    read_result: list[dict[str, Any]] = []
    read_errors: list[Exception] = []
    rotate_errors: list[Exception] = []

    def reader() -> None:
        try:
            read_result.append(gate.read_verified("det-rec"))
        except Exception as exc:  # pragma: no cover
            read_errors.append(exc)

    def revoker() -> None:
        try:
            assert entered_get.wait(timeout=5.0)
            gate.rotate_key("k2", k2, revoke_previous=True)
            revoke_finished.set()
        except Exception as exc:  # pragma: no cover
            rotate_errors.append(exc)

    t_read = threading.Thread(target=reader)
    t_revoke = threading.Thread(target=revoker)
    t_read.start()
    assert entered_get.wait(timeout=5.0)
    t_revoke.start()

    # While read holds the gate lock, rotation/revocation MUST NOT finish yet.
    assert not revoke_finished.wait(timeout=0.15)

    # Release the read; it completes consistently against the pre-revocation snapshot.
    release_get.set()
    t_read.join(timeout=5.0)
    t_revoke.join(timeout=5.0)
    assert not read_errors and not rotate_errors
    assert read_result == [{"state": "consistent"}]
    assert revoke_finished.is_set()

    # Every subsequent read after revocation deterministically fails with REVOKED_KEY.
    with pytest.raises(RecordIntegrityError) as exc_info:
        gate.read_verified("det-rec")
    assert exc_info.value.category is IntegrityFailureCategory.REVOKED_KEY


def test_optional_audit_configuration_and_exception_chaining() -> None:
    """Optional audit_logger=None still fails closed; configured failure chains __cause__."""
    raw_storage = InMemoryRecordStorage()
    registry = _make_registry()

    # 1. Optional audit_logger=None: fails closed without returning tampered data.
    gate_no_audit = CryptographicIntegrityGate(raw_storage, registry, audit_logger=None)
    gate_no_audit.write_record("opt-rec", {"role": "viewer"})
    tampered = dict(raw_storage.get("opt-rec") or {})
    tampered["data"] = {"role": "admin"}
    raw_storage.put("opt-rec", tampered)

    with pytest.raises(RecordIntegrityError) as exc_no_audit:
        gate_no_audit.read_verified("opt-rec")
    assert exc_no_audit.value.category is IntegrityFailureCategory.INVALID_SIGNATURE

    # 2. Configured audit_logger that fails persistence: raises AuditPersistenceError
    #    with __cause__ chained to the original AuditError.
    failing_audit = SecurityAuditLogger(hmac_key=_key())
    gate_with_audit = CryptographicIntegrityGate(
        raw_storage, registry, audit_logger=failing_audit
    )
    cause_exc = AuditError("audit disk unavailable")
    with patch.object(failing_audit, "record_event", side_effect=cause_exc):
        with pytest.raises(AuditPersistenceError) as exc_audit:
            gate_with_audit.read_verified("opt-rec")
    assert exc_audit.value.category is IntegrityFailureCategory.AUDIT_FAILURE
    assert exc_audit.value.__cause__ is cause_exc


def test_application_interface_cannot_receive_unverified_storage_record() -> None:
    """An application handler using only CryptographicIntegrityGate never sees tampered data."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    gate = CryptographicIntegrityGate(storage, _make_registry(), audit_logger=audit)
    gate.write_record("acct-1", {"tier": "standard", "quota": 10})

    def app_get_account_quota(integrity_gate: CryptographicIntegrityGate, acct_id: str) -> int:
        # Application code interacts exclusively with the gate, never raw storage.
        record = integrity_gate.read_verified(acct_id)
        return int(record["quota"])

    assert app_get_account_quota(gate, "acct-1") == 10

    # Tamper directly inside untrusted storage behind the application's back.
    raw = dict(storage.get("acct-1") or {})
    raw["data"] = {"tier": "enterprise", "quota": 1_000_000}
    storage.put("acct-1", raw)

    returned_value: int | None = None
    with pytest.raises(RecordIntegrityError) as exc_info:
        returned_value = app_get_account_quota(gate, "acct-1")
    assert returned_value is None
    assert exc_info.value.category is IntegrityFailureCategory.INVALID_SIGNATURE
    assert "1000000" not in str(exc_info.value)


def test_public_key_registry_apis_do_not_expose_raw_key_bytes() -> None:
    """Public KeyRegistry and gate.registry APIs expose PublicKeyInfo only (no key bytes)."""
    active_secret = b"ACTIVE_SECRET_KEY_MATERIAL_32_BYTES"
    retired_secret = b"RETIRED_SECRET_KEY_MATERIAL_32BYTES"
    revoked_secret = b"REVOKED_SECRET_KEY_MATERIAL_32BYTES"
    registry = _make_registry(
        active_id="k-act",
        active_key=active_secret,
        retired={"k-ret": retired_secret},
        revoked={"k-rev": revoked_secret},
    )
    gate = CryptographicIntegrityGate(InMemoryRecordStorage(), registry)

    for info in (
        registry.active_key(),
        registry.get_key("k-act"),
        registry.get_key("k-ret"),
        registry.get_key("k-rev"),
        registry.get_verification_key("k-act"),
        registry.get_verification_key("k-ret"),
        gate.registry.active_key(),
        gate.registry.get_key("k-ret"),
    ):
        assert info is not None
        assert not isinstance(info, SigningKeyEntry)
        assert not hasattr(info, "key")
        for secret in (active_secret, retired_secret, revoked_secret):
            assert secret.decode("ascii") not in repr(info)

    assert registry.get_status("k-act") is KeyStatus.ACTIVE
    assert registry.get_status("k-ret") is KeyStatus.RETIRED
    assert registry.get_status("k-rev") is KeyStatus.REVOKED
    assert registry.get_status("k-missing") is None
    assert registry.get_key("k-missing") is None

    with pytest.raises(RecordIntegrityError) as exc_rev:
        registry.get_verification_key("k-rev")
    assert exc_rev.value.category is IntegrityFailureCategory.REVOKED_KEY

    with pytest.raises(RecordIntegrityError) as exc_unk:
        registry.get_verification_key("k-missing")
    assert exc_unk.value.category is IntegrityFailureCategory.UNKNOWN_KEY


def test_signed_record_deep_immutability_and_storage_isolation() -> None:
    """Mutating SignedRecord.data copies cannot alter the verified record or storage."""
    storage = InMemoryRecordStorage()
    gate = CryptographicIntegrityGate(storage, _make_registry())
    original = {
        "nested": {"role": "viewer", "flags": ["read"]},
        "items": [{"id": 1}],
    }
    signed = gate.write_record("deep-rec", original)
    empty = gate.write_record("deep-empty", {})

    # Property is read-only.
    with pytest.raises(AttributeError):
        signed.data = {}  # type: ignore[misc]

    # Internal frozen snapshot rejects direct mutation.
    with pytest.raises(TypeError):
        signed._data["nested"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        signed._data["nested"]["role"] = "admin"  # type: ignore[index]
    with pytest.raises(AttributeError):
        signed._data["nested"]["flags"].append("write")  # type: ignore[attr-defined]

    # Mutating returned defensive copies does not affect SignedRecord or storage.
    copy_view = signed.data
    copy_view["nested"]["role"] = "admin"
    copy_view["nested"]["flags"].append("delete")
    copy_view["items"].append({"id": 999})
    assert signed.data == original
    assert gate.read_verified("deep-rec") == original
    assert empty.data == {}
    assert json.loads(json.dumps(signed.data, sort_keys=True)) == original
    assert signed.to_envelope()["data"] == original


@pytest.mark.parametrize("bad_version", [0, -1, True, "2", 1.5, 1_000_001])
def test_invalid_expected_schema_version_fails_closed_and_audits(bad_version: Any) -> None:
    """Invalid expected_schema_version fails closed with auditing in read & migrate."""
    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=_key())
    gate = CryptographicIntegrityGate(storage, _make_registry(), audit_logger=audit)
    gate.write_record("sv-rec", {"secret_payload": "do-not-log"}, schema_version=1)

    with pytest.raises(RecordValidationError) as read_exc:
        gate.read_verified_record(
            "sv-rec",
            expected_schema_version=bad_version,
            correlation_id="corr-sv-read",
        )
    assert isinstance(read_exc.value.__cause__, RecordValidationError)

    with pytest.raises(RecordValidationError) as mig_exc:
        gate.migrate_record(
            "sv-rec",
            expected_schema_version=bad_version,
            correlation_id="corr-sv-mig",
        )
    assert isinstance(mig_exc.value.__cause__, RecordValidationError)

    records = audit.get_records()
    assert len(records) == 2
    for rec, corr in zip(records, ("corr-sv-read", "corr-sv-mig")):
        assert rec["severity"] == "CRITICAL"
        assert rec["details"]["failure_category"] == "INVALID_FORMAT"
        assert rec["details"]["record_id"] == "sv-rec"
        assert rec["details"]["correlation_id"] == corr
        assert "do-not-log" not in json.dumps(rec)

    # Configured audit failure chains AuditError into AuditPersistenceError.
    cause = AuditError("audit write failed")
    with patch.object(audit, "record_event", side_effect=cause):
        with pytest.raises(AuditPersistenceError) as ap_exc:
            gate.read_verified_record("sv-rec", expected_schema_version=bad_version)
    assert ap_exc.value.__cause__ is cause
