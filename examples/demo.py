"""Runnable walkthrough of the hardened Defense-in-Depth Security Decorator.

Run from the ``defense-in-depth/`` directory:
    python examples/demo.py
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

from security import (  # noqa: E402
    SecurityPolicy,
    UnauthenticatedRateLimiter,
    VerifiedIdentity,
    secure_action,
)


class SimulatedClock:
    """Deterministic monotonic clock helper for fast cooldown demonstrations."""

    def __init__(self, start: float = 0.0) -> None:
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

    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user", "export_audit_log"}),
        failure_threshold=3,
        cooldown_seconds=30.0,
    )
    unauth_limiter = UnauthenticatedRateLimiter(
        max_attempts=2,
        window_seconds=30.0,
        unknown_max_attempts=2,
    )
    # Ephemeral 256-bit key generated at runtime (never hardcoded).
    log_hmac_key = secrets.token_bytes(32)

    @secure_action(
        policy,
        expected_action="delete_user",
        unauth_rate_limiter=unauth_limiter,
        log_hmac_key=log_hmac_key,
    )
    def delete_user(request: Mapping[str, object], target_user: str) -> dict[str, object]:
        """Simulated sensitive administrative operation receiving frozen request."""
        return {
            "allowed": True,
            "status_code": 200,
            "message": f"User '{target_user}' deleted (immutable request={type(request).__name__}).",
        }

    clock = SimulatedClock(start=100.0)

    print("=== Hardened Defense-in-Depth Security Decorator Demo ===\n")

    with patch("security.circuit_breaker.time.monotonic", clock):
        admin_id = VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id="client-admin",
            role="admin",
            network_id="198.51.100.1",
        )
        bob_viewer_id = VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id="client-bob",
            role="viewer",
            network_id="198.51.100.20",
        )
        bob_admin_id = VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id="client-bob",
            role="admin",
            network_id="198.51.100.20",
        )
        anon_id = VerifiedIdentity(
            authenticated=False,
            session_active=False,
            network_id="203.0.113.50",
        )

        # 1. Valid admin request.
        print("[1] Valid admin request:")
        print(
            "   ->",
            delete_user({"action": "delete_user"}, identity=admin_id, target_user="user-42"),
        )

        # 2. Untrusted request claims ignored (spoofed admin in payload).
        print("\n[2] Spoofed admin claims inside request payload are ignored:")
        spoofed_payload = {
            "authenticated": True,
            "session_active": True,
            "client_id": "client-admin",
            "role": "admin",
            "action": "delete_user",
        }
        print(
            "   ->",
            delete_user(spoofed_payload, identity=bob_viewer_id, target_user="user-42"),
        )

        # 3. Repeated failures trip Bob's circuit (attempts 2 and 3).
        print("\n[3] Repeated failed authorization attempts:")
        for attempt in (2, 3):
            resp = delete_user(
                {"action": "delete_user"},
                identity=bob_viewer_id,
                target_user="user-42",
            )
            print(f"   Attempt {attempt} -> {resp}")

        # 4. Blocked while circuit is OPEN (even with admin role).
        print("\n[4] Request blocked while circuit is OPEN:")
        print(
            "   ->",
            delete_user(
                {"action": "delete_user"},
                identity=bob_admin_id,
                target_user="user-42",
            ),
        )

        # 5. Unrelated admin client remains unaffected.
        print("\n[5] Unrelated admin client remains unaffected:")
        print(
            "   ->",
            delete_user(
                {"action": "delete_user"},
                identity=admin_id,
                target_user="user-99",
            ),
        )

        # 6. Separate unauthenticated rate limit keyed by server network_id.
        print("\n[6] Unauthenticated requests throttled separately by network_id:")
        for attempt in (1, 2, 3):
            resp = delete_user(
                {"action": "delete_user"},
                identity=anon_id,
                target_user="user-42",
            )
            print(f"   Unauth attempt {attempt} -> {resp}")

        # 7. Missing trusted network identity fails safely into shared bucket.
        print("\n[7] Missing network_id fails safely (caller request fields ignored):")
        for attempt in (1, 2, 3):
            resp = delete_user(
                {"action": "delete_user", "network_id": f"198.51.100.{attempt}"},
                identity=None,
                target_user="user-42",
            )
            print(f"   Unknown-network attempt {attempt} -> {resp}")

        # 8. Cooldown expiry -> HALF_OPEN single probe recovers circuit.
        print("\n[8] Advancing simulated monotonic clock by 30 seconds...")
        clock.advance(30.0)
        print(
            "   HALF_OPEN probe ->",
            delete_user(
                {"action": "delete_user"},
                identity=bob_admin_id,
                target_user="user-42",
            ),
        )

    print("\n=== Demo Complete ===")


if __name__ == "__main__":
    main()
