"""Runnable walkthrough of Network, Host, and Application layered security.

Uses synthetic identities and temporary runtime-generated credentials only.

Run from the ``defense-in-depth/`` directory:
    python examples/demo_layers.py
"""

from __future__ import annotations

from collections.abc import Mapping
import logging
from pathlib import Path
import secrets
import sys
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cryptography.fernet import Fernet  # noqa: E402

from security import (  # noqa: E402
    AuthService,
    SecurityPolicy,
    SourceRateLimiter,
    VerifiedIdentity,
    secure_layered_action,
    validate_host_environment,
)


class SimulatedClock:
    """Deterministic monotonic clock for fast window demonstrations."""

    def __init__(self, start: float = 500.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s | %(name)s | %(message)s",
    )

    print("=== DBERT Defense-in-Depth: Layered Security Demo ===\n")

    # 1. Host Layer — boot-time validation (fail closed on DEBUG=True in production).
    print("[1] Host Layer — rejecting DEBUG=True in production:")
    temp_env = {
        "APP_ENV": "production",
        "DEBUG": "True",
        "SECURITY_VAULT_KEY": Fernet.generate_key().decode("ascii"),
        "SECURITY_SIGNER_KEY": secrets.token_urlsafe(32),
        "SECURITY_LOG_HMAC_KEY": secrets.token_urlsafe(32),
    }
    bad_host = validate_host_environment(temp_env)
    print(f"   -> ok={bad_host.ok}, exit_code={bad_host.exit_code}, errors={bad_host.errors}")

    print("\n[2] Host Layer — valid production configuration:")
    temp_env["DEBUG"] = "False"
    good_host = validate_host_environment(temp_env)
    print(
        f"   -> ok={good_host.ok}, exit_code={good_host.exit_code}, "
        f"vault_ready={good_host.vault_ready}"
    )

    # Set up synthetic identities & temporary credentials for Application + Network layers.
    log_key = secrets.token_bytes(32)
    auth = AuthService(session_ttl_seconds=120.0, log_hmac_key=log_key)
    alice_pw = secrets.token_urlsafe(16)
    bob_pw = secrets.token_urlsafe(16)
    auth.register_user("alice-admin", alice_pw, role="admin")
    auth.register_user("bob-admin", bob_pw, role="admin")

    alice_token = auth.login("alice-admin", alice_pw, network_id="198.51.100.10")
    bob_token = auth.login("bob-admin", bob_pw, network_id="198.51.100.20")
    assert alice_token is not None and bob_token is not None

    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
        failure_threshold=3,
        cooldown_seconds=30.0,
    )
    net_limiter = SourceRateLimiter(
        max_requests=5,
        window_seconds=10.0,
        log_hmac_key=log_key,
    )

    @secure_layered_action(
        policy,
        expected_action="delete_user",
        required_capability="users:delete",
        network_limiter=net_limiter,
        log_hmac_key=log_key,
    )
    def delete_user(request: Mapping[str, object], target: str) -> dict[str, object]:
        return {
            "allowed": True,
            "status_code": 200,
            "message": f"Deleted '{target}'.",
        }

    def attach_capabilities(
        base: VerifiedIdentity,
        caps: frozenset[str],
    ) -> VerifiedIdentity:
        return VerifiedIdentity(
            authenticated=base.authenticated,
            session_active=base.session_active,
            client_id=base.client_id,
            role=base.role,
            network_id=base.network_id,
            capabilities=caps,
        )

    clock = SimulatedClock()
    auth_calls = 0

    def tracked_bob_auth() -> VerifiedIdentity:
        nonlocal auth_calls
        auth_calls += 1
        return attach_capabilities(
            auth.verify_session(bob_token, network_id="198.51.100.20"),
            frozenset({"users:read"}),  # lacks users:delete
        )

    def tracked_alice_auth() -> VerifiedIdentity:
        return attach_capabilities(
            auth.verify_session(alice_token, network_id="198.51.100.10"),
            frozenset({"users:delete"}),  # least-privilege match
        )

    with patch("security.circuit_breaker.time.monotonic", clock):
        # 3. Authenticated admin WITHOUT required capability -> 403 (least privilege).
        print("\n[3] Authenticated user lacking 'users:delete' capability -> 403:")
        resp_no_cap = delete_user(
            {"action": "delete_user", "capabilities": ["users:delete"]},  # spoofed ignored
            source_id="198.51.100.20",
            identity_provider=tracked_bob_auth,
            target="user-42",
        )
        print("   ->", resp_no_cap)

        # 4. Authorized admin WITH required capability -> 200.
        print("\n[4] Authorized user passing Network + AuthN + AuthZ + Capability -> 200:")
        resp_ok = delete_user(
            {"action": "delete_user"},
            source_id="198.51.100.10",
            identity_provider=tracked_alice_auth,
            target="user-42",
        )
        print("   ->", resp_ok)

        # 5. Flood a source past 5 req / 10s; confirm 6th is rejected BEFORE AuthN.
        print("\n[5] Network Layer — 6th request from same source rejected before AuthN:")
        flood_auth_calls = 0

        def flood_auth() -> VerifiedIdentity:
            nonlocal flood_auth_calls
            flood_auth_calls += 1
            return VerifiedIdentity(
                authenticated=False,
                session_active=False,
                network_id="203.0.113.99",
            )

        responses = [
            delete_user(
                {"action": "delete_user"},
                source_id="203.0.113.99",
                identity_provider=flood_auth,
                target="user-42",
            )
            for _ in range(6)
        ]
        print(f"   Requests 1-5 statuses: {[r['status_code'] for r in responses[:5]]}")
        print(f"   Request 6 (pre-auth):  {responses[5]}")
        print(f"   AuthN invocations (should be 5, not 6): {flood_auth_calls}")

    print("\n=== Layered Security Demo Complete ===")


if __name__ == "__main__":
    main()
