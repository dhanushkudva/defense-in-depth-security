# Threat Model — Defense-in-Depth Layered Security

> **Scope:** Educational threat model for the `defense-in-depth-security` Python reference library. This model does **not** certify production readiness or replace a full deployment review (TLS, reverse proxies, OS hardening, KMS/HSM, SIEM).

---

## 1. Assets

| Asset | Security Goal | Primary Controls |
| :--- | :--- | :--- |
| **Protected administrative operations** (e.g., `delete_user`) | Confidentiality, Integrity, Availability | `secure_layered_action`, `secure_action`, bound `expected_action`, RBAC, explicit `required_capability` |
| **User credentials & session tokens** | Confidentiality, Integrity | `hashlib.scrypt` with unique random salts, opaque CSPRNG tokens stored only as SHA-256 digests |
| **Encrypted JSON configuration** | Confidentiality, Integrity | `ConfigVault` (Fernet: AES-128-CBC + HMAC-SHA256) |
| **Signed JSON payloads** | Integrity, Authenticity | `PayloadSigner` (canonical JSON + HMAC-SHA256 + `hmac.compare_digest()`) |
| **Cryptographic keys** (`SECURITY_VAULT_KEY`, `SECURITY_SIGNER_KEY`, `SECURITY_LOG_HMAC_KEY`) | Confidentiality, Integrity | Separate environment variables, boot-time validation, redacted `__repr__`, never logged |
| **Audit logs** | Integrity, Privacy | Direct UTF-8 stream/file-handle writes isolated from app logs (logical `security.audit` channel, `propagate=False`), HMAC-SHA256 hash chain over canonical JSON, recursive secret redaction, fail-closed integrity verification, and log throttling |
| **Stored application records** | Integrity, Authenticity | `CryptographicIntegrityGate` enforcing HMAC-SHA256 over canonical JSON (`record_id`, `schema_version`, `data`) at the `RecordStorage` boundary, immutable `KeyRegistry`, defensive snapshots, and fail-closed `SecurityAuditLogger` integration |
| **Process CPU & memory** | Availability | Bounded `OrderedDict` LRU caches (`CircuitBreaker`, `UnauthenticatedRateLimiter`, `SourceRateLimiter`, `AuthService`), `scrypt` length bounds, snapshot depth limits |

---

## 2. Trust Boundaries

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Zone"]
        Caller["Client / Request Payload"]
    end

    subgraph Edge["Network Layer (Boundary 1)"]
        NRL["SourceRateLimiter (5 req / 10s)"]
    end

    subgraph Host["Host Layer (Boundary 2 — Boot Time)"]
        HV["validate_host_environment()"]
        Vault["ConfigVault (Fernet)"]
    end

    subgraph App["Application Layer (Boundary 3)"]
        Auth["AuthService (scrypt + opaque sessions)"]
        Dec["secure_action (Circuit Breaker + RBAC + Capability)"]
        Op["Protected Operation"]
    end

    Caller -->|"untrusted source + payload"| NRL
    HV -.->|"gates startup"| App
    Vault -.->|"decrypts config"| HV
    NRL -->|"allowed only"| Auth
    Auth -->|"VerifiedIdentity + capabilities"| Dec
    Dec -->|"frozen snapshot"| Op
```

1. **Boundary 1 — Network / Caller → Application:** Incoming `source_id`, raw payloads, credentials, and tokens are **untrusted**. Anything inside `request` (such as `role`, `authenticated`, `action`, `capabilities`, or `network_id`) is treated as attacker-controlled.
2. **Boundary 2 — Host Environment → Process Startup:** Environment variables (`APP_ENV`, `DEBUG`, secret keys) are validated fail-closed before serving requests.
3. **Boundary 3 — Authentication → Authorization → Operation:** Only server-verified `VerifiedIdentity` objects cross from `AuthService` into `secure_action`; protected operations receive immutable snapshots (`MappingProxyType` / `tuple` / `frozenset`).

---

## 3. Threats by Layer

### Network Layer (`security/layers/network.py`)
- **Volumetric / brute-force flooding before authentication:** Repeated calls could exhaust `scrypt` / session-store CPU or flood audit logs before AuthN rejects them.
  - *Mitigation:* `SourceRateLimiter` enforces `5 requests / 10 seconds` per validated source using `time.monotonic()` strictly **before** `identity_provider()` or `secure_action` runs, returning `429 rate_limit_exceeded`.
- **Memory exhaustion via spoofed source IDs:** Attackers sending random source IDs could grow tracking dicts indefinitely.
  - *Mitigation:* Reuses bounded `OrderedDict` LRU eviction (`max_sources`) and expired-entry pruning; missing `source_id` (`None`) routes to a dedicated unknown-source bucket without evicting known entries.
- **Invalid or alias source IDs (whitespace/control chars):**
  - *Mitigation:* Strictly validated via `validate_client_id()`; invalid sources return `400 invalid_source`.

### Host Layer (`security/layers/host.py`)
- **Debug mode left enabled in production:** `DEBUG=True` in production risks exposing stack traces, internal state, and verbose diagnostics.
  - *Mitigation:* `validate_host_environment()` rejects `DEBUG=True` when `APP_ENV=production` and returns `HostStartupResult(ok=False, exit_code=1, ...)`.
- **Missing or malformed startup secrets:** Starting with empty, non-ASCII, short, or invalid Fernet/HMAC keys could fail open or crash mid-request.
  - *Mitigation:* Boot validation checks required env vars and validates keys through the existing `ConfigVault`, `PayloadSigner`, and `validate_log_hmac_key` modules without printing secret values.
- **Ambiguous environment detection:** Unset or misspelled `APP_ENV` could skip production checks.
  - *Mitigation:* Fails closed on missing or unknown `APP_ENV`.

### Application Layer (`security/layers/application.py` & `security/decorator.py`)
- **Privilege escalation / overly broad role permissions:** Having role `"admin"` might grant access to *every* protected action even when a specific session should only perform one task.
  - *Mitigation:* `secure_layered_action` requires an explicit `required_capability`, enforced strictly against `VerifiedIdentity.capabilities` (default-deny `403 forbidden` when absent).
- **Capability spoofing in request payload:** Attackers passing `{"capabilities": ["users:delete"]}` inside `request`.
  - *Mitigation:* Decorator never reads capabilities, roles, or auth state from `request`.
- **Action spoofing / confused deputy & enumeration:**
  - *Mitigation:* Explicit `expected_action` binding, uniform generic `403` responses, and atomic `CircuitBreaker` (`HALF_OPEN` single probe).
- **Authentication vs. Authorization confusion:**
  - *Mitigation:* Missing/unknown/expired/revoked credentials always return `401`; valid sessions lacking role or capability return `403`.
- **Log injection & PII/secret leakage:**
  - *Mitigation:* Structured JSON (`ensure_ascii=True`) with HMAC-SHA256-hashed identifier fingerprints and throttled warnings.

---

### Audit Trail Threats (`security/audit.py`)
- **Log tampering, insertion, deletion, or reordering:** An attacker modifying or removing entries in a local file to hide intrusion activity.
  - *Mitigation:* Every record includes a contiguous `sequence` number, `prev_hash` link, and keyed HMAC-SHA256 `entry_mac` over canonical JSON (`canonical_json_bytes`). `SecurityAuditLogger` verifies existing persistent files on startup and fails closed (`AuditIntegrityError`) rather than appending to a corrupted chain.
- **Tail truncation (prefix deletion):** Dropping the newest *N* lines from the end of a local file still yields a cryptographically valid prefix.
  - *Mitigation / Limitation:* **Not detectable from the local file alone.** External periodic checkpointing of `(sequence, entry_mac)` to WORM object storage or a remote SIEM is required to detect tail truncation.
- **Tamper-evident vs. immutable (WORM) storage:** Local append-only JSONL files provide **tamper evidence**, not true **immutability**. A host-level attacker with write access can delete or overwrite the file; if they also obtain `SECURITY_LOG_HMAC_KEY`, they can forge a brand-new valid chain.
- **Secret or PII leakage into audit records:** Callers accidentally passing passwords, tokens, JWT/OTP/TOTP/MFA/recovery codes, session IDs, CSRF/XSRF tokens, passphrases, card numbers, PINs, `scrypt$` hashes, Bearer strings, Fernet tokens, or keys inside `details`.
  - *Mitigation / Limitation:* `redact_sensitive_data()` recursively scrubs sensitive key names and secret value patterns before serialization and MAC calculation; `source_ref` and `user_ref` store HMAC-SHA256 fingerprints only. **Callers must never rely exclusively on automatic redaction to protect raw secrets** (arbitrary secrets under innocent key names cannot all be detected heuristically).
- **Undetected brute-force / authorization-probing bursts:** Slow-burn or burst authentication/authorization failures across endpoints.
  - *Mitigation:* Sliding-window detector alerts with a chained `CRITICAL` `security_alert` on the **11th** auth/authz failure from a single source within 60 seconds (with alert deduplication and a fail-safe bucket for missing `source_id`).

### Cryptographic Integrity Gate Threats (`security/layers/integrity.py`)
- **Storage tampering, corruption, or non-JSON injection:** An attacker with write access to the database/store alters record payloads, injects `NaN`/`Inf` or unsupported objects, or corrupts signatures.
  - *Mitigation:* Storage is treated as untrusted. `CryptographicIntegrityGate.read_verified(record_id)` fetches the envelope, validates strict JSON types and exact 64-char hex signatures (normalized consistently), snapshots the data **before** computing HMAC-SHA256 via `canonical_json_bytes()` + `hmac.compare_digest()`, and returns a fresh defensive copy of the exact verified snapshot.
- **Record substitution / schema confusion:** Moving a validly signed envelope from `record_id="B"` into slot `"A"`, or returning `schema_version=1` when `2` is expected.
  - *Mitigation:* `record_id`, `schema_version`, and `data` are all bound inside the signed canonical payload; read checks enforce exact match against the requested `record_id` and optional `expected_schema_version`.
- **Compromised or retired signing keys:** Continuing to trust a compromised key or signing new data with a retired key.
  - *Mitigation:* Immutable `KeyRegistry` enforces **exactly one `active` key** (only `active` may sign). `retired` keys may verify legacy records during migration; `revoked` keys are rejected for both signing and verification with zero fallback.
- **Rollback / replay of older valid records (Limitation):** Replacing a current record with an entire older, validly signed snapshot for the same `record_id` and `schema_version` passes HMAC verification.
  - *Residual Risk / Mitigation:* HMAC alone **cannot** detect rollback. Deployments requiring rollback protection must add trusted monotonic version counters or externally anchored checkpoints (e.g., WORM storage, consensus log, or KMS/HSM counter).
- **Silent migration corruption or concurrent race:** Updating a record before verifying it, or overwriting a concurrent update during key rotation.
  - *Mitigation:* `migrate_record()` verifies first, handles valid `{}` records, re-signs with the active key, and calls atomic `compare_and_replace()` under an `RLock()`. Any verification error, CAS conflict, or storage exception leaves original storage untouched.
- **Audit failure bypass / secret leakage:** Suppressing tamper alerts when logging fails or leaking keys/signatures/payloads into logs.
  - *Mitigation / Note:* `audit_logger` is explicitly optional (`None` disables audit trails/alerting while preserving fail-closed integrity rejections). When configured, distinct failure categories (`INVALID_SIGNATURE`, `UNKNOWN_KEY`, `REVOKED_KEY`, `INVALID_FORMAT`, `INVALID_RECORD`, `KEY_CONFIGURATION_FAILURE`, `AUDIT_FAILURE`) emit safe metadata only via `SecurityAuditLogger.record_event()`. If audit persistence fails, `AuditPersistenceError` is raised with exception chaining (`__cause__`) and unverified data is never returned.
- **Direct storage bypass, key encapsulation & single-process locking:** Application code must access records solely through `CryptographicIntegrityGate`, never raw `RecordStorage`. Public `KeyRegistry` APIs return secret-free `PublicKeyInfo` descriptors rather than raw key bytes, and `SignedRecord` stores a deeply frozen snapshot internally while returning fresh defensive copies from `.data`. These are Python encapsulation safeguards (not isolation against malicious code executing inside the same process). All gate reads, writes, rotations, revocations, and migrations serialize end-to-end under a single-process `threading.RLock()` for consistent linearizable registry snapshots.

## 4. Weak Link in the Previous Educational Architecture

Before adding `security/layers/`, the architecture had two notable weak links:

1. **No pre-authentication source throttling:** Previously, `UnauthenticatedRateLimiter` ran **inside** `secure_action` *after* the caller had already performed authentication/session lookup to construct `VerifiedIdentity`. An attacker could trigger expensive authentication checks (such as `scrypt` or session store lookups) on every request without being blocked at the network edge first.
2. **Coarse-grained role-only authorization & missing boot-time guardrails:** A valid `"admin"` session could invoke any action in `SecurityPolicy.protected_actions` without a per-action capability/scope check, and nothing prevented starting the app with `APP_ENV=production` and `DEBUG=True` or invalid vault/signer keys.

**How the new layers mitigate these weaknesses:**
- `SourceRateLimiter` runs **strictly before** `identity_provider()` / AuthN inside `secure_layered_action`, dropping excess traffic with `429` before auth resources are spent.
- `validate_host_environment()` / `assert_host_ready()` fail closed at startup with `exit_code=1` if production debug mode is on or required security keys fail validation through `ConfigVault`/`PayloadSigner`.
- Explicit `required_capability` checks enforce **least privilege** on top of RBAC using only server-verified `VerifiedIdentity.capabilities`.

---

## 5. Residual Risks & Limitations

- **Single-process in-memory state:** `SourceRateLimiter`, `UnauthenticatedRateLimiter`, `CircuitBreaker`, and `AuthService` do not share state across multiple workers, containers, or hosts. Distributed deployments need Redis/edge rate limiting (e.g., NGINX, Envoy, WAF).
- **Env-var presence ≠ secure secret storage:** `validate_host_environment()` verifies that environment variables exist and pass cryptographic format checks, but **cannot** prove secrets came from a KMS/HSM/Vault or are protected from OS-level process inspection.
- **Trusted upstream `source_id`:** The library assumes `source_id` comes from the server's transport peer address, never from an unvalidated `X-Forwarded-For` header.
- **Shared unknown-source bucket:** When `source_id` is unavailable (`None`), unauthenticated callers share one conservative bucket, prioritizing fail-safe throttling over source isolation.
- **No `AuthService.login()` credential throttling built in:** Callers must wrap login endpoints with `SourceRateLimiter` (or an equivalent edge limiter) to prevent online password guessing.
- **No key rotation (`MultiFernet` / `kid`), no MFA, synchronous functions only, and no asymmetric non-repudiation for `PayloadSigner`.**
- **Python `frozen=True` reflection caveat:** `object.__setattr__()` can still mutate frozen dataclasses in Python.
- **Audit log key + file compromise:** Possessing both the local `.jsonl` file and `SECURITY_LOG_HMAC_KEY` allows forging a consistent chain; store keys separately and ship checkpoints/logs off-host to WORM storage or a SIEM.
- **Crash/write-error durability (`fsync`) & startup TOCTOU:** Direct stream writes halt the logger without advancing sequence/chain state (and `last_alert_at` is stamped only after alert persistence). When audit persistence fails inside `secure_action()`, `AuditError` or `AuditIntegrityError` propagates fail-closed; application callers must handle these exceptions. `fsync_on_write=True` requests OS-level persistence (and POSIX parent-directory sync on creation), but carries latency costs, depends on OS/hardware write-cache behavior, and cannot prevent partial-line writes during sudden power loss. A brief TOCTOU window remains between single-pass startup verification and append-handle open, and multi-process writes to the same file are not synchronized.
- **Not production-ready.**
