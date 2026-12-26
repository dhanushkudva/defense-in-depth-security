"""Runnable walkthrough of the Cryptographic Integrity Gate layer.

Demonstrates:
    1. Storage-boundary record signing and verified retrieval (only record_id passed).
    2. Tampered record rejection and safe CRITICAL audit event emission.
    3. Valid empty-dictionary record ({}) handling.
    4. Key rotation, retired-key verification, and atomic record migration.
    5. Revoked-key rejection.

Run from the ``defense-in-depth/`` directory:
    python examples/demo_integrity.py
"""

from __future__ import annotations

from pathlib import Path
import secrets
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security import (  # noqa: E402
    CryptographicIntegrityGate,
    InMemoryRecordStorage,
    KeyRegistry,
    RecordIntegrityError,
    SecurityAuditLogger,
)


def main() -> None:
    print("=== Cryptographic Integrity Gate Demo ===\n")

    storage = InMemoryRecordStorage()
    audit = SecurityAuditLogger(hmac_key=secrets.token_bytes(32))
    registry = KeyRegistry(
        {
            "k-2026-01": {
                "key": secrets.token_bytes(32),
                "status": "active",
                "metadata": {"purpose": "record-integrity"},
            }
        }
    )
    gate = CryptographicIntegrityGate(storage, registry, audit_logger=audit)

    # 1. Write & read verified record through the storage boundary.
    gate.write_record("policy-001", {"tier": "gold", "limit": 500}, schema_version=1)
    print("[1] Verified read:", gate.read_verified("policy-001", expected_schema_version=1))

    # 2. Valid empty dict record.
    gate.write_record("empty-001", {})
    print("[2] Empty record verified read:", gate.read_verified("empty-001"))

    # 3. Simulate tampering directly inside untrusted storage.
    raw = dict(storage.get("policy-001") or {})
    raw["data"] = {"tier": "platinum", "limit": 999999}
    storage.put("policy-001", raw)
    try:
        gate.read_verified("policy-001", correlation_id="demo-tamper")
    except RecordIntegrityError as exc:
        print(f"[3] Tampered read blocked: category={exc.category.value}")

    # 4. Rotate key, verify retired empty record, and migrate atomically.
    gate.rotate_key("k-2026-02", secrets.token_bytes(32), revoke_previous=False)
    migrated = gate.migrate_record("empty-001", correlation_id="demo-migrate")
    print(f"[4] Migrated 'empty-001' to key_id={migrated.key_id}, data={migrated.data}")

    # 5. Revoke previous key; old records still signed with it are now rejected.
    gate.write_record("legacy-002", {"note": "old"}, schema_version=1)
    gate.rotate_key("k-2026-03", secrets.token_bytes(32), revoke_previous=True)
    try:
        gate.read_verified("legacy-002", correlation_id="demo-revoked")
    except RecordIntegrityError as exc:
        print(f"[5] Revoked-key read blocked: category={exc.category.value}")

    print("\nAudit failure categories recorded:")
    for entry in audit.get_records():
        print(
            f"   seq={entry['sequence']} severity={entry['severity']} "
            f"category={entry['details']['failure_category']} "
            f"key_id={entry['details'].get('key_id')}"
        )

    print(f"\nAudit chain valid: {audit.verify_integrity().valid}")
    print("=== Demo Complete ===")


if __name__ == "__main__":
    main()
