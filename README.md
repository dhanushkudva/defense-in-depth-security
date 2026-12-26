# Defense-in-Depth Security Decorator

A modular Python security library demonstrating layered access control and the three pillars of the **CIA Triad**—**Confidentiality**, **Integrity**, and **Availability**—through a hardened `secure_action` decorator.

> **Disclaimer:** This project is an educational reference implementation demonstrating core security engineering patterns. It is **not** production-ready and does not replace hardened identity providers, distributed rate limiters, or API gateways.

---

## Project Overview

Single-layer authorization checks fail when policies are mutated, callers spoof identities or action names, repeated failed probes exhaust resources, or logs leak sensitive data. **Defense-in-Depth Security Decorator** wraps synchronous operations in an ordered, fail-closed pipeline:

1. Request validation and recursive immutable snapshotting (`MappingProxyType` / `tuple` / `frozenset`)
2. Trusted server-side `VerifiedIdentity` check (untrusted auth/role/client keys inside `request` are ignored)
3. Separate per-network rate limiting for unauthenticated / inactive-session failures (`UnauthenticatedRateLimiter`)
4. Atomic per-client circuit breaker with bounded LRU storage and `HALF_OPEN` single-probe recovery (`CircuitBreaker`)
5. Explicit `expected_action` binding to prevent action-spoofing / confused-deputy attacks
6. Default-deny policy check and RBAC role enforcement returning uniform generic `403` responses
7. Structured JSON audit logging (`ensure_ascii=True`) with keyed **HMAC-SHA256** client/network fingerprints (`log_hmac_key` / `SECURITY_LOG_HMAC_KEY` / ephemeral CSPRNG fallback) and throttled open-circuit logging

`cryptography` is used for Fernet encryption at rest (`security/vault.py`); all other modules rely strictly on Python's standard library, and `pytest` is used for automated testing.

## Problem Statement

Applications commonly suffer from three interrelated authorization weaknesses:

1. **Weak or spoofable access checks** allow unauthenticated, expired-session, mismatched-action, or low-privilege callers to reach sensitive operations.
2. **Mutable configuration or request objects** allow policies or payloads to be altered between validation and execution (TOCTOU).
3. **Unbounded failed attempts** expose systems to role/action enumeration, memory exhaustion, and log flooding.

## CIA Triad Explanation

| Pillar | How This Project Demonstrates It | Module |
| :--- | :--- | :--- |
| **Confidentiality** | Verifies passwords with `hashlib.scrypt` and opaque CSPRNG session tokens stored only as SHA-256 hashes, enforces RBAC strictly from `VerifiedIdentity`, ignores untrusted request claims, binds functions to `expected_action`, returns uniform `403` payloads, encrypts JSON configuration at rest via Fernet, and pseudonymizes identifiers with keyed HMAC-SHA256 in JSON logs. | `security/auth.py`, `security/decorator.py`, `security/vault.py` |
| **Integrity** | Uses a `@dataclass(frozen=True)` `SecurityPolicy` with exact-type validation (`type(x) is ...`), strict ASCII identifier regexes, safe numeric bounds (handling `OverflowError`, `NaN`, `Inf`), immutable request snapshots, canonical JSON HMAC-SHA256 signing/verification (`hmac.compare_digest()`), and an HMAC-SHA256 hash-chained `SecurityAuditLogger`. | `security/policy.py`, `security/signer.py`, `security/audit.py` |
| **Availability** | Uses a thread-safe, bounded `CircuitBreaker` (with atomic state transitions, epoch guards, `HALF_OPEN` single-probe recovery, and read-only config properties) plus a separate `UnauthenticatedRateLimiter` keyed by trusted network identity (with a fail-safe dedicated bucket when network identity is unavailable). | `security/circuit_breaker.py` |

## Layered Architecture (`security/layers/`)

The repository implements three composable Defense-in-Depth layers reusing the existing core modules (zero duplication):

| Layer | Module | Responsibility |
| :--- | :--- | :--- |
| **Network** | `security/layers/network.py` | Thread-safe, bounded `SourceRateLimiter` (default **5 requests / 10s** per validated source via `time.monotonic()`) executed **before** authentication. Single-process in-memory only. |
| **Host** | `security/layers/host.py` | Boot-time `validate_host_environment()` / `assert_host_ready()`: rejects `DEBUG=True` when `APP_ENV=production`, checks required security env vars, validates keys via `ConfigVault`, `PayloadSigner`, and `validate_log_hmac_key`, and fails closed with `exit_code=1` without printing secrets. |
| **Application** | `security/layers/application.py` | `secure_layered_action()` composes `SourceRateLimiter` → AuthN → `secure_action` with an explicit, mandatory `required_capability` (least privilege; never trusted from `request`). |
| **Integrity Gate** | `security/layers/integrity.py` | Storage-boundary `CryptographicIntegrityGate` with immutable `KeyRegistry` (single `active`, `retired`, `revoked`), canonical JSON HMAC-SHA256 verification (`canonical_json_bytes` + `hmac.compare_digest()`), atomic `compare_and_replace` migration, defensive snapshots, and fail-closed `SecurityAuditLogger` integration. |

### Request Execution Order

1. **Host Layer (at startup):** `validate_host_environment()` must return `ok=True` (`exit_code=0`).
2. **Network Layer:** `SourceRateLimiter.check_source(source_id)` → `429 rate_limit_exceeded` (or `400 invalid_source`) **before** authentication runs.
3. **Authentication Resolution:** `identity_provider()` (e.g., `AuthService.verify_session(token)`).
4. **Request Validation & Freeze:** Recursive immutable snapshot (`MappingProxyType` / `tuple` / `frozenset`).
5. **AuthN & Active Session:** `401 unauthenticated` / `401 inactive_session`.
6. **Per-Client Circuit Breaker:** Atomic check + `HALF_OPEN` single probe → `429 circuit_open`.
7. **Bound Action, RBAC & Capability:** `expected_action` match + policy allowlist + role + explicit `required_capability` → uniform generic `403 forbidden`.
8. **Protected Operation:** Runs with immutable snapshot and emits secret-free JSON audit log.

See [THREAT_MODEL.md](THREAT_MODEL.md) for assets, trust boundaries, threats, the weak link in the previous architecture, mitigations, and residual risks.

## Defense-in-Depth Architecture

```mermaid
flowchart LR
    A["Request (frozen snapshot)"] --> B["Authentication (VerifiedIdentity)"]
    B --> C["Session Validation"]
    C --> D["Circuit Breaker (atomic + HALF_OPEN)"]
    D --> E["Authorization (bound action + RBAC)"]
    E --> F["Protected Operation"]

    B -- "Missing / False" --> R1["401 + Network Rate Limit"]
    C -- "Inactive / False" --> R2["401 + Network Rate Limit"]
    D -- "OPEN / Probe In Flight" --> R3["429 Fail-Fast (Retry-After int)"]
    E -- "Mismatch / Unknown / Wrong Role" --> R4["Generic 403 + Record Failure"]
```

## Authentication vs. Authorization (`security/auth.py`)

`AuthService` demonstrates why **Authentication (AuthN)** and **Authorization (AuthZ)** must stay strictly separated:

| Dimension | Authentication (`AuthService`) | Authorization (`secure_action`) |
| :--- | :--- | :--- |
| **Question** | *"Who are you, and is your session active?"* | *"Are you allowed to perform this action?"* |
| **Mechanism** | `hashlib.scrypt` (unique 16-byte salt, constant-time verify, dummy hash for unknown users) + opaque `secrets.token_urlsafe(32)` tokens stored only as SHA-256 digests | Bound `expected_action` + default-deny `SecurityPolicy` RBAC + per-client `CircuitBreaker` |
| **Failure status** | `401` (`unauthenticated` or `inactive_session` on expired/revoked token) | `403` (`forbidden`, uniform generic payload) |

```mermaid
flowchart LR
    L["login(user, password)"] --> T["Opaque CSPRNG Token (hash stored)"]
    T --> V["verify_session(token)"]
    V -- "Missing / Unknown" --> E1["401 unauthenticated"]
    V -- "Expired / Revoked" --> E2["401 inactive_session"]
    V -- "Active VerifiedIdentity" --> S["secure_action (Circuit Breaker + RBAC)"]
    S -- "Wrong Role / Mismatch" --> E3["403 forbidden"]
    S -- "Authorized" --> O["200 Protected Operation"]
```

## Project Directory Structure

```text
defense-in-depth/
│
├── security/
│   ├── __init__.py          # Public exports
│   ├── policy.py            # Frozen SecurityPolicy and shared exact-type validators
│   ├── circuit_breaker.py   # CircuitBreaker (HALF_OPEN, LRU) & UnauthenticatedRateLimiter
│   ├── decorator.py         # VerifiedIdentity (+capabilities), secure_action, JSON logging
│   ├── vault.py             # Fernet encryption-at-rest ConfigVault for JSON configs
│   ├── signer.py            # Canonical JSON HMAC-SHA256 PayloadSigner
│   ├── auth.py              # scrypt password hashing & opaque server-side AuthService
│   ├── audit.py             # Tamper-evident HMAC-chained SecurityAuditLogger & alerting
│   └── layers/
│       ├── __init__.py      # Layered control exports
│       ├── network.py       # Pre-auth SourceRateLimiter (5 req / 10s, bounded)
│       ├── host.py          # Boot-time APP_ENV / DEBUG / vault key validation
│       ├── application.py       # secure_layered_action (network + capability least privilege)
│       └── integrity.py         # Storage-boundary CryptographicIntegrityGate & KeyRegistry
│
├── tests/
│   ├── __init__.py
│   ├── test_policy.py       # Policy validation, exact types, bounds, OverflowError, immutability
│   ├── test_circuit_breaker.py  # Atomic transitions, HALF_OPEN, epoch races, LRU, concurrency
│   ├── test_decorator.py    # Identity isolation, spoofing, freezing, rate limiting, JSON logs
│   ├── test_vault.py        # Fernet round trips, file persistence, tamper/missing-key recovery
│   ├── test_signer.py       # Canonical signing, tamper/wrong-key checks, recovery, safe logs
│   ├── test_auth.py         # scrypt hashing, token hashing, expiry, logout, 401 vs 403, logs
│   ├── test_layers.py       # Network pre-auth limit, host boot checks, capabilities, integration
│   ├── test_audit.py        # HMAC chain, tampering, restart fail-closed, >10/min alert, redaction
│   └── test_integrity.py    # Integrity gate, key lifecycle, CAS migration, rollback/audit limits
│
├── examples/
│   ├── demo.py              # Runnable walkthrough of layered decorator defenses
│   ├── auth_demo.py         # Runnable walkthrough of AuthN (401) vs AuthZ (403)
│   ├── demo_layers.py       # Runnable walkthrough of Network, Host & Application layers
│   └── demo_integrity.py    # Runnable walkthrough of storage-boundary Integrity Gate
│
├── THREAT_MODEL.md          # Assets, trust boundaries, threats, weak link & residual risks
├── .env.example             # Placeholder-only environment variable template
├── README.md
├── requirements.txt
└── .gitignore
```

## Installation Instructions

Requires **Python 3.10+** (tested with Python 3.14.7).

```bash
cd defense-in-depth
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Environment Variables

Copy `.env.example` to `.env` (already excluded by `.gitignore`) or export these separate keys in your environment before using `ConfigVault`, `PayloadSigner`, or cross-restart audit log correlation:

| Variable | Module | Format / Requirement |
| :--- | :--- | :--- |
| `APP_ENV` | `security/layers/host.py` | Required startup environment (`production`, `staging`, `development`, or `test`). |
| `DEBUG` | `security/layers/host.py` | Boolean flag (`true`/`false`/`1`/`0`/`yes`/`no`); **must not be `True` in `production`**. |
| `SECURITY_VAULT_KEY` | `security/vault.py` | URL-safe base64-encoded 32-byte Fernet key (`Fernet.generate_key()`). |
| `SECURITY_SIGNER_KEY` | `security/signer.py` | Dedicated secret string, at least 32 UTF-8 bytes (separate from vault/log keys). |
| `SECURITY_LOG_HMAC_KEY` | `security/decorator.py`, `security/audit.py` | Secret string (>= 32 UTF-8 bytes). **Mandatory** for persistent file-backed `SecurityAuditLogger` (no ephemeral fallback); optional ephemeral fallback for in-memory logs only. |

Generate keys locally without committing them:

```bash
python -c "from cryptography.fernet import Fernet; print('SECURITY_VAULT_KEY=' + Fernet.generate_key().decode())"
python -c "import secrets; print('SECURITY_SIGNER_KEY=' + secrets.token_urlsafe(32))"
python -c "import secrets; print('SECURITY_LOG_HMAC_KEY=' + secrets.token_urlsafe(32))"
```

## How to Run the Demos

```bash
python examples/demo.py
python examples/auth_demo.py
python examples/demo_layers.py
python examples/demo_integrity.py
```

All demos use deterministic monotonic clocks (or in-memory storage) so rate-limit windows, cooldown recovery, session expiration, and integrity verification complete immediately.

## How to Execute Tests

```bash
python -m pytest -v
```

All **174** automated tests verify exact-type policy validation, `OverflowError`/`NaN`/`Inf` rejection, `client_id` whitespace/control-char rejection, untrusted request-claim isolation, action-spoofing protection, recursive request freezing, `UnauthenticatedRateLimiter` (including fail-safe unknown-network bucketing), atomic `CircuitBreaker` transitions, `HALF_OPEN` single-probe concurrency, epoch race protection, bounded LRU eviction, log throttling, HMAC-SHA256 key validation and fingerprint consistency, structured JSON injection escaping, shared breakers, exception propagation, Fernet encryption-at-rest (`ConfigVault`), deterministic HMAC-SHA256 payload signing/verification (`PayloadSigner`), `scrypt` password hashing + opaque server-side sessions (`AuthService`, 401 vs. 403), Network/Host/Application layered controls (`SourceRateLimiter` pre-auth gating, boot-time `DEBUG=True` rejection, capability least privilege), tamper-evident audit logging (`SecurityAuditLogger` HMAC chain, fail-closed restart verification, >10/min sliding-window alerting, nested secret redaction), and the storage-boundary `CryptographicIntegrityGate` (immutable `KeyRegistry`, key rotation/revocation, atomic CAS migration, snapshot isolation, audit fail-closed).

## Example Input and Output

### Example Usage

```python
import secrets
from security import SecurityPolicy, VerifiedIdentity, secure_action

policy = SecurityPolicy(
    required_roles=frozenset({"admin"}),
    protected_actions=frozenset({"delete_user", "export_audit_log"}),
    failure_threshold=3,
    cooldown_seconds=30.0,
)

# Inject a 32+ byte secret from your secrets manager or SECURITY_LOG_HMAC_KEY.
log_hmac_key = secrets.token_bytes(32)

@secure_action(policy, expected_action="delete_user", log_hmac_key=log_hmac_key)
def delete_user(request, target_user: str):
    return {
        "allowed": True,
        "status_code": 200,
        "message": f"User '{target_user}' deleted (immutable request={type(request).__name__}).",
    }

verified_admin = VerifiedIdentity(
    authenticated=True,
    session_active=True,
    client_id="client-admin",
    role="admin",
    network_id="198.51.100.1",
)

result = delete_user({"action": "delete_user"}, identity=verified_admin, target_user="user-42")
```

### Encryption at Rest (`ConfigVault`) & Integrity Signing (`PayloadSigner`)

```python
from security import ConfigVault, PayloadSigner

# Keys are loaded automatically from SECURITY_VAULT_KEY and SECURITY_SIGNER_KEY.
vault = ConfigVault()
signer = PayloadSigner()

config = {"required_roles": ["admin"], "protected_actions": ["delete_user"]}
signature = signer.sign(config)
token = vault.encrypt_config(config)
vault.save_encrypted("config.enc", config)

loaded = vault.load_encrypted("config.enc")
assert signer.verify(loaded, signature) is True
```

### Authentication & Opaque Sessions (`AuthService`)

```python
import secrets
from security import AuthService, SecurityPolicy, secure_action

log_key = secrets.token_bytes(32)
auth = AuthService(session_ttl_seconds=300.0, log_hmac_key=log_key)
auth.register_user("alice", secrets.token_urlsafe(18), role="admin")

# Issue opaque CSPRNG token after scrypt verification; store only its SHA-256 digest.
token = auth.login("alice", "<password>", network_id="198.51.100.1")
identity = auth.verify_session(token, network_id="198.51.100.1")

# Pass server-verified identity into @secure_action (AuthZ is checked separately).
# Call auth.logout(token) or auth.revoke_user_sessions("alice") to revoke.
```

### Tamper-Evident Security Audit Trail (`SecurityAuditLogger`)

```python
from security import SecurityAuditLogger, secure_action, verify_audit_log

# Persistent file-backed logging requires a stable SECURITY_LOG_HMAC_KEY (>= 32 bytes).
with SecurityAuditLogger(log_path="audit.jsonl") as audit:
    @secure_action(policy, expected_action="delete_user", audit_logger=audit)
    def delete_user(request):
        return {"allowed": True, "status_code": 200}

    # On the 11th auth/authz failure from a single source within 60 seconds,
    # a CRITICAL `security_alert` entry is appended to the HMAC-chained log.
    check = verify_audit_log("audit.jsonl")
    assert check.valid is True
```

### Actual Demo Output

```text
INFO | security.decorator | {"event":"authorization_success","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"authorized","client_ref":"hmac-sha256:2df8b7dcfeea2acf","role":"admin"}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"insufficient_role","client_ref":"hmac-sha256:dde573936b81c3f3","failures":1}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"insufficient_role","client_ref":"hmac-sha256:dde573936b81c3f3","failures":2}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"insufficient_role_circuit_opened","client_ref":"hmac-sha256:dde573936b81c3f3","failures":3}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"circuit_open","client_ref":"hmac-sha256:dde573936b81c3f3","retry_after":30,"suppressed_attempts":1}
INFO | security.decorator | {"event":"authorization_success","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"authorized","client_ref":"hmac-sha256:2df8b7dcfeea2acf","role":"admin"}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"unauthenticated","network_ref":"hmac-sha256:442ec5dc2e347f9a"}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"unauthenticated","network_ref":"hmac-sha256:442ec5dc2e347f9a"}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"unauthenticated_rate_limited","network_ref":"hmac-sha256:442ec5dc2e347f9a","retry_after":30,"suppressed_attempts":1}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"unauthenticated","network_scope":"unavailable"}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"unauthenticated","network_scope":"unavailable"}
WARNING | security.decorator | {"event":"authorization_failure","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"unauthenticated_rate_limited_unknown_network","network_scope":"unavailable","retry_after":30,"suppressed_attempts":1}
INFO | security.decorator | {"event":"authorization_success","operation":"main.<locals>.delete_user","expected_action":"delete_user","reason":"half_open_probe_authorized","client_ref":"hmac-sha256:dde573936b81c3f3","role":"admin"}
=== Hardened Defense-in-Depth Security Decorator Demo ===

[1] Valid admin request:
   -> {'allowed': True, 'status_code': 200, 'message': "User 'user-42' deleted (immutable request=mappingproxy)."}

[2] Spoofed admin claims inside request payload are ignored:
   -> {'allowed': False, 'status_code': 403, 'error': 'forbidden', 'message': 'Access denied.'}

[3] Repeated failed authorization attempts:
   Attempt 2 -> {'allowed': False, 'status_code': 403, 'error': 'forbidden', 'message': 'Access denied.'}
   Attempt 3 -> {'allowed': False, 'status_code': 403, 'error': 'forbidden', 'message': 'Access denied.'}

[4] Request blocked while circuit is OPEN:
   -> {'allowed': False, 'status_code': 429, 'error': 'circuit_open', 'message': 'Too many failed authorization attempts. Try again after cooldown.', 'retry_after': 30}

[5] Unrelated admin client remains unaffected:
   -> {'allowed': True, 'status_code': 200, 'message': "User 'user-99' deleted (immutable request=mappingproxy)."}

[6] Unauthenticated requests throttled separately by network_id:
   Unauth attempt 1 -> {'allowed': False, 'status_code': 401, 'error': 'unauthenticated', 'message': 'Authentication required.'}
   Unauth attempt 2 -> {'allowed': False, 'status_code': 401, 'error': 'unauthenticated', 'message': 'Authentication required.'}
   Unauth attempt 3 -> {'allowed': False, 'status_code': 429, 'error': 'too_many_requests', 'message': 'Too many unauthenticated attempts. Try again later.', 'retry_after': 30}

[7] Missing network_id fails safely (caller request fields ignored):
   Unknown-network attempt 1 -> {'allowed': False, 'status_code': 401, 'error': 'unauthenticated', 'message': 'Authentication required.'}
   Unknown-network attempt 2 -> {'allowed': False, 'status_code': 401, 'error': 'unauthenticated', 'message': 'Authentication required.'}
   Unknown-network attempt 3 -> {'allowed': False, 'status_code': 429, 'error': 'too_many_requests', 'message': 'Too many unauthenticated attempts. Try again later.', 'retry_after': 30}

[8] Advancing simulated monotonic clock by 30 seconds...
   HALF_OPEN probe -> {'allowed': True, 'status_code': 200, 'message': "User 'user-42' deleted (immutable request=mappingproxy)."}

=== Demo Complete ===
```

## Security Design Decisions

- **Verified Identity Separation:** `VerifiedIdentity` is strictly separated from untrusted `request` mappings so spoofed payload fields (`authenticated`, `role`, `client_id`) can never escalate privileges.
- **Immutable Request Snapshots:** Requests are recursively converted into `MappingProxyType`, `tuple`, and `frozenset` snapshots before authorization checks run, preventing TOCTOU mutations between check and use.
- **Bound Action & Uniform `403`:** Every decorated function is bound to an explicit `expected_action`. Action mismatches, unconfigured actions, and wrong roles all return the identical external `403` response to prevent action enumeration, while internal JSON logs keep the exact failure reason.
- **Atomic `HALF_OPEN` Circuit Breaker:** `acquire_permission()`, `record_failure_atomic()`, and `record_success_atomic()` execute under a single `threading.Lock()` using an `epoch` guard so concurrent delayed successes cannot wipe a newly opened circuit and only one probe runs during `HALF_OPEN`.
- **Bounded Memory & Log Throttling:** Both `CircuitBreaker` and `UnauthenticatedRateLimiter` use `OrderedDict` with expired-entry pruning and `max_clients` LRU eviction (preferring non-OPEN entries before OPEN entries), plus throttled open-circuit logging.
- **Structured JSON Audit Logs with HMAC-SHA256:** Logs use `json.dumps(..., ensure_ascii=True)` and keyed HMAC-SHA256 fingerprints (`hmac-sha256:<16 hex>`, via explicit `log_hmac_key` exact `bytes`—rejecting `str` and `bytearray`—the `SECURITY_LOG_HMAC_KEY` environment variable encoded as UTF-8 and requiring at least 32 UTF-8 bytes, or an ephemeral per-decorator `secrets.token_bytes(32)` key—never hardcoded) so newlines, pipes, Unicode line separators, BiDi overrides, PII, and secrets cannot leak or be brute-forced offline without the secret key.
- **Fail-Safe Unknown-Network Throttling:** When trusted `VerifiedIdentity.network_id` is unavailable, unauthenticated failures never trust caller-supplied payload fields and instead route to a dedicated `unknown_network` bucket inside `UnauthenticatedRateLimiter` that cannot collide with valid IDs or evict known network entries.
- **RFC 9110 `retry_after` Consistency:** `429` responses round remaining seconds up to an integer with a minimum of `1` (`max(1, math.ceil(seconds))`), computed from the same atomic lock acquisition as the rejection.
- **Strict Exact-Type Validation:** Shared validators enforce `type(x) is ...`, ASCII identifier allowlists, sensible upper bounds, and explicit `OverflowError`/`NaN`/`Inf` handling.

## Known Limitations

- **Synchronous functions only:** `secure_action` explicitly rejects `async def` coroutine functions with `TypeError`. Async frameworks require a dedicated `async_secure_action` implementation.
- **Single-process in-memory state:** `CircuitBreaker` and `UnauthenticatedRateLimiter` store state in process memory and are not synchronized across multiple workers, containers, or hosts.
- **Python `frozen=True` dataclass limitation:** `SecurityPolicy` and `VerifiedIdentity` block normal attribute mutation/deletion, but Python cannot prevent deliberate low-level reflection such as `object.__setattr__()`.
- **External identity provider required:** `VerifiedIdentity` assumes a trusted upstream middleware (JWT verifier, mTLS, or session store) constructs it accurately; this library does not validate cryptographic credentials itself.
- **Per-policy role set:** One `SecurityPolicy` maps one `required_roles` set to `protected_actions` rather than a per-action role matrix.
- **Shared unknown-network contention:** If upstream middleware fails to supply a trusted `network_id`, all unauthenticated callers lacking network attribution share the conservative unknown-network bucket (protecting availability/security over distinguishing anonymous sources). Authenticated requests are unaffected.
- **Ephemeral default HMAC key:** When neither `log_hmac_key` nor `SECURITY_LOG_HMAC_KEY` is configured, each decorated function generates a fresh ephemeral CSPRNG key, meaning log fingerprints will not correlate across separate decorators or process restarts unless a shared secret key is provided.
- **Encryption & Integrity Trade-offs:**
  - `ConfigVault` uses Fernet (AES-128-CBC + HMAC-SHA256), which provides authenticated encryption at rest with a simple, misuse-resistant API; however, key rotation requires upgrading to `MultiFernet`, and file permission hardening (`0o600`) is best-effort on non-POSIX systems such as Windows.
  - `PayloadSigner` uses symmetric HMAC-SHA256 with `hmac.compare_digest()` and canonical JSON (`sort_keys=True`, `allow_nan=False`). It protects integrity and authenticity between parties sharing the secret, but does **not** provide asymmetric non-repudiation (unlike Ed25519/RSA signatures).
  - Separate environment variables (`SECURITY_VAULT_KEY`, `SECURITY_SIGNER_KEY`, `SECURITY_LOG_HMAC_KEY`) limit blast radius if one key is compromised.
- **Authentication / Session Trade-offs (`security/auth.py`):**
  - User records and opaque sessions live in process memory (`OrderedDict` bounded by `max_sessions`) and are not shared across workers/restarts.
  - `login()` runs a dummy `scrypt` check for unknown users to reduce timing differences, but does **not** yet enforce its own per-account/IP brute-force lockout, MFA, or password-complexity rules beyond length bounds (`1–1024`).
  - Keeping revoked session hashes until eviction lets `verify_session()` distinguish `inactive_session` from `unknown_session_token` for educational clarity, while returning the same `401` class.
  - `scrypt` parameters (`n=2**14, r=8, p=1`, ~16 MiB) are balanced for educational demos and fast tests; tune upward per OWASP recommendations for production workloads.
- **Layered Controls Caveats (`security/layers/`):**
  - `SourceRateLimiter` stores state in process memory (single-process only); multi-worker deployments require Redis or edge/WAF rate limiting.
  - `validate_host_environment()` confirms env-var presence and cryptographic key format only—it does **not** prove secrets are securely stored at rest (use a KMS/HSM/Secrets Manager in production).
  - See [THREAT_MODEL.md](THREAT_MODEL.md) for full residual risk analysis.
- **Security Audit Trail Caveats (`security/audit.py`):**
  - **Tamper-evident, not immutable:** A local append-only JSONL file with HMAC-SHA256 chaining *detects* edits, deletions, reordering, and malformed entries after the fact, but cannot *prevent* a privileged host attacker from modifying or deleting the file. True immutability requires external WORM storage or a remote SIEM.
  - **Key management, correlation & restart behavior:** Persistent file-backed logging requires a stable `SECURITY_LOG_HMAC_KEY` (or explicit `hmac_key >= 32` bytes) and refuses ephemeral fallback. To correlate `client_ref`/`network_ref` between `security.decorator` logs and `SecurityAuditLogger` entries, configure the same `SECURITY_LOG_HMAC_KEY` (or pass the same explicit key bytes to both). On restart, `SecurityAuditLogger` performs a single-pass read verifying the trailing newline, exact schema, field types, and full HMAC chain—failing closed with `AuditIntegrityError` rather than silently appending to a corrupted chain.
  - **Write failures & `fsync` durability:** Audit entries write directly to an owned UTF-8 handle (avoiding global logging-registry growth and silent `handleError()` swallowing). A failed write/flush halts further appends and leaves `sequence`/`prev_hash` unchanged; `last_alert_at` is stamped only after a `security_alert` record persists. When an opt-in `audit_logger` fails to persist inside `secure_action()`, `AuditError` or `AuditIntegrityError` propagates fail-closed—application callers should handle these exceptions explicitly. Optional `fsync_on_write=True` calls `os.fsync()` (plus best-effort POSIX parent-directory sync on file creation), though it adds I/O latency and still cannot guarantee crash atomicity on drives with volatile write caches or against mid-line power loss.
  - **Automatic redaction is defense-in-depth only:** `redact_sensitive_data()` covers sensitive key names (including passwords, tokens, JWT/OTP/TOTP/MFA/recovery codes, session IDs, CSRF/XSRF tokens, passphrases, card numbers, PINs, auth headers, and key fields) and known value patterns (`scrypt$`, `Bearer`, PEM headers, Fernet tokens). Callers must **never** rely exclusively on automatic redaction to protect raw secrets.
  - **Startup TOCTOU, tail truncation & multi-process limits:** A narrow TOCTOU window exists between startup verification and opening the file handle, and multi-process writes to the same file are not synchronized. Deleting the newest *N* entries leaves a valid prefix unless `(sequence, entry_mac)` is periodically anchored externally.
  - **Single-process alert state:** Sliding-window failure counters (`> 10` auth/authz failures per 60s per source) reside in memory and are not shared across multiple workers or hosts.
- **Cryptographic Integrity Gate Caveats (`security/layers/integrity.py`):**
  - **No rollback/replay detection from HMAC alone:** A valid HMAC-SHA256 proves a record was signed by an active or retired key for its `record_id` and `schema_version`, but **cannot** detect replacement with an older, previously valid record. Preventing rollback requires trusted monotonic versions or externally protected checkpoints (e.g., WORM logs or hardware counters).
  - **Storage adapter & access boundary:** Application components **must** read and write records exclusively through `CryptographicIntegrityGate` rather than accessing `RecordStorage` directly (though Python cannot prevent deliberate code holding a reference to the raw adapter from bypassing the gate). The repository ships a thread-safe `InMemoryRecordStorage` adapter implementing `RecordStorage`; persistent adapters (PostgreSQL, SQLite, DynamoDB, etc.) must implement `compare_and_replace()` with a transaction or conditional write so concurrent migrations stay atomic.
  - **Optional audit logging & fail-closed behavior:** `audit_logger` is intentionally optional (`None` by default). Omitting it still enforces fail-closed integrity verification, **but** disables tamper-evident audit trails and alerting for integrity failures. When configured, failures emit safe metadata only (`failure_category`, `timestamp`, valid `record_id`/`key_id`/`correlation_id`); secrets, signatures, and payloads are never logged. If audit persistence fails, `AuditPersistenceError` is raised with the underlying error chained (`__cause__`) and unverified data is never returned.
  - **Concurrency, encapsulation & immutability:** All gate operations (`write_record`, `read_verified`, `read_verified_record`, `rotate_key`, `revoke_key`, `migrate_record`) serialize end-to-end under a single-process `threading.RLock()` so reads observe one consistent linearizable registry snapshot (not distributed across processes). Public `KeyRegistry` inspection APIs return secret-free `PublicKeyInfo` descriptors (never raw key bytes), `SignedRecord` stores a deeply frozen internal snapshot and returns fresh detached `.data` copies, and `KeyRegistry` blocks attribute reassignment/deletion via `__setattr__`/`__delattr__`. As always in Python, these are encapsulation safeguards—not protection against malicious code running inside the same process (e.g., `object.__setattr__()` or private-attribute inspection).
- **Not production-ready:** Missing distributed state, automated key rotation (`MultiFernet` / `kid` tagging), asymmetric signing, MFA/login throttling, async support, and SIEM/OpenTelemetry integration.

## Future Improvements

- Add `async_secure_action` for ASGI frameworks (`FastAPI`, `Starlette`).
- Support Redis or another shared atomic store for multi-instance deployments.
- Add automated HMAC key rotation (with key ID `kid` tagging in audit log records).
- Add immutable per-action role mappings using `MappingProxyType[str, frozenset[str]]`.
- Add sliding-window or token-bucket rate limiting and automatic probe release hooks for distributed systems.
