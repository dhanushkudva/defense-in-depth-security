"""Runnable walkthrough of Authentication vs. Authorization with opaque sessions.

Run from the ``defense-in-depth/`` directory:
    python examples/auth_demo.py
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

from security import AuthService, SecurityPolicy, secure_action  # noqa: E402


class SimulatedClock:
    """Deterministic monotonic clock helper for fast expiration demonstrations."""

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

    # Generate ephemeral runtime credentials and log HMAC key (never hardcoded).
    log_hmac_key = secrets.token_bytes(32)
    admin_password = secrets.token_urlsafe(18)
    viewer_password = secrets.token_urlsafe(18)

    auth = AuthService(session_ttl_seconds=60.0, log_hmac_key=log_hmac_key)
    auth.register_user("alice-admin", admin_password, role="admin")
    auth.register_user("bob-viewer", viewer_password, role="viewer")

    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
        failure_threshold=3,
        cooldown_seconds=30.0,
    )

    @secure_action(policy, expected_action="delete_user", log_hmac_key=log_hmac_key)
    def delete_user(request: Mapping[str, object], target_user: str) -> dict[str, object]:
        return {
            "allowed": True,
            "status_code": 200,
            "message": f"User '{target_user}' deleted.",
        }

    clock = SimulatedClock(start=200.0)

    print("=== Authentication vs. Authorization Demo (Opaque Sessions) ===\n")

    with patch("security.auth.time.monotonic", clock):
        # 1. Invalid password -> login fails (returns None).
        print("[1] Login with wrong password:")
        bad_login = auth.login("alice-admin", "incorrect-value", network_id="203.0.113.9")
        print("   -> token issued:", bad_login is not None)

        # 2. Valid logins issue opaque CSPRNG session tokens (hashes stored server-side).
        admin_token = auth.login("alice-admin", admin_password, network_id="198.51.100.1")
        viewer_token = auth.login("bob-viewer", viewer_password, network_id="198.51.100.2")
        assert admin_token is not None and viewer_token is not None

        # 3. Missing/unknown session token -> 401 Unauthenticated (AuthN failure).
        print("\n[2] Unknown session token -> 401 (Authentication failure):")
        print(
            "   ->",
            delete_user(
                {"action": "delete_user"},
                identity=auth.verify_session("invalid-token", network_id="203.0.113.9"),
                target_user="user-42",
            ),
        )

        # 4. Authenticated viewer calling admin action -> 403 Forbidden (AuthZ failure).
        print("\n[3] Valid viewer session calling admin action -> 403 (Authorization failure):")
        print(
            "   ->",
            delete_user(
                {"action": "delete_user"},
                identity=auth.verify_session(viewer_token, network_id="198.51.100.2"),
                target_user="user-42",
            ),
        )

        # 5. Authenticated admin calling admin action -> 200 OK.
        print("\n[4] Valid admin session calling admin action -> 200 (Authorized):")
        print(
            "   ->",
            delete_user(
                {"action": "delete_user"},
                identity=auth.verify_session(admin_token, network_id="198.51.100.1"),
                target_user="user-42",
            ),
        )

        # 6. Logout revokes session -> 401 Inactive Session.
        print("\n[5] After logout -> 401 (Inactive session):")
        auth.logout(admin_token)
        print(
            "   ->",
            delete_user(
                {"action": "delete_user"},
                identity=auth.verify_session(admin_token, network_id="198.51.100.1"),
                target_user="user-42",
            ),
        )

        # 7. Session expiration via monotonic clock -> 401 Inactive Session.
        print("\n[6] Advancing simulated clock 60s -> viewer session expired (401):")
        clock.advance(60.0)
        print(
            "   ->",
            delete_user(
                {"action": "delete_user"},
                identity=auth.verify_session(viewer_token, network_id="198.51.100.2"),
                target_user="user-42",
            ),
        )

    print("\n=== AuthN vs. AuthZ Demo Complete ===")


if __name__ == "__main__":
    main()
