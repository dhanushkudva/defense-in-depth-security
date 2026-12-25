"""Tests for Authentication vs. Authorization and opaque server-side sessions."""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import logging
import secrets
from typing import Any
from unittest.mock import patch

import pytest

from security import (
    AuthService,
    DuplicateUserError,
    PasswordPolicyError,
    SecurityPolicy,
    hash_password,
    secure_action,
    verify_password,
)


class FakeMonotonicClock:
    """Deterministic monotonic clock for fast session-expiration tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


def _random_password() -> str:
    return secrets.token_urlsafe(16)


def test_scrypt_password_hashing_unique_salts_and_verification() -> None:
    """Identical passwords produce unique salted hashes and verify strictly."""
    pw = _random_password()
    h1 = hash_password(pw)
    h2 = hash_password(pw)

    assert h1.startswith("scrypt$")
    assert h1 != h2  # unique random salt per hash
    assert verify_password(pw, h1) is True
    assert verify_password(pw, h2) is True
    assert verify_password(pw + "x", h1) is False
    assert verify_password("", h1) is False
    assert verify_password(pw, "malformed-hash") is False
    assert verify_password(pw, "scrypt$999$8$1$aa$bb") is False  # non-power-of-two n
    assert verify_password(pw, "scrypt$1073741824$8$1$aa$bb") is False  # excessive n

    for bad_pw in ("", "x" * 1025, 12345):
        with pytest.raises(PasswordPolicyError):
            hash_password(bad_pw)  # type: ignore[arg-type]


def test_user_registration_and_invalid_credentials() -> None:
    """Duplicate usernames fail; wrong passwords and unknown users return None."""
    auth = AuthService(log_hmac_key=secrets.token_bytes(32))
    pw = _random_password()
    auth.register_user("alice", pw, "admin")

    with pytest.raises(DuplicateUserError):
        auth.register_user("alice", _random_password(), "viewer")

    assert auth.login("alice", "wrong-value", network_id="198.51.100.1") is None
    assert auth.login("unknown-user", pw, network_id="198.51.100.1") is None
    assert auth.login(123, pw) is None  # type: ignore[arg-type]
    assert auth.active_session_count() == 0
    assert "AuthService(<redacted>)" in repr(auth)


def test_opaque_session_stores_only_token_hashes() -> None:
    """Server stores SHA-256 digests of opaque CSPRNG tokens, never raw tokens."""
    auth = AuthService(log_hmac_key=secrets.token_bytes(32))
    pw = _random_password()
    auth.register_user("alice", pw, "admin")

    token = auth.login("alice", pw, network_id="198.51.100.10")
    assert token is not None
    assert len(token) >= 43  # 32 bytes base64url

    expected_digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    assert token not in auth._sessions
    assert expected_digest in auth._sessions
    assert auth.active_session_count() == 1


def test_session_expiration_logout_and_bulk_revocation() -> None:
    """Sessions expire via monotonic clock, revoke on logout, and support bulk revoke."""
    clock = FakeMonotonicClock()
    auth = AuthService(session_ttl_seconds=60.0, log_hmac_key=secrets.token_bytes(32))
    pw = _random_password()
    auth.register_user("bob", pw, "viewer")

    with patch("security.auth.time.monotonic", clock):
        t1 = auth.login("bob", pw, network_id="203.0.113.5")
        t2 = auth.login("bob", pw, network_id="203.0.113.6")
        assert t1 is not None and t2 is not None
        assert auth.active_session_count() == 2

        # Active before expiry.
        id_active = auth.verify_session(t1, network_id="203.0.113.5")
        assert id_active.authenticated is True
        assert id_active.session_active is True

        # Logout revokes only t1.
        assert auth.logout(t1) is True
        assert auth.logout(t1) is False  # idempotent
        assert auth.logout("nonexistent-token") is False
        id_revoked = auth.verify_session(t1, network_id="203.0.113.5")
        assert id_revoked.authenticated is True
        assert id_revoked.session_active is False
        assert auth.active_session_count() == 1

        # Bulk revoke invalidates remaining sessions for user.
        assert auth.revoke_user_sessions("bob") == 1
        assert auth.active_session_count() == 0
        assert auth.verify_session(t2).session_active is False

        # New session expires after TTL.
        t3 = auth.login("bob", pw)
        assert t3 is not None
        clock.advance(59.9)
        assert auth.verify_session(t3).session_active is True
        clock.advance(0.1)
        id_expired = auth.verify_session(t3)
        assert id_expired.authenticated is True
        assert id_expired.session_active is False

        # Unknown / missing / non-ASCII tokens are unauthenticated.
        assert auth.verify_session(None).authenticated is False
        assert auth.verify_session("unknown-token").authenticated is False
        assert auth.verify_session("bad-\u2028-token").authenticated is False


def test_authn_401_vs_authz_403_integration_with_secure_action() -> None:
    """End-to-end AuthService -> VerifiedIdentity -> secure_action separates 401 vs 403."""
    clock = FakeMonotonicClock()
    hmac_key = secrets.token_bytes(32)
    auth = AuthService(session_ttl_seconds=60.0, log_hmac_key=hmac_key)
    admin_pw = _random_password()
    viewer_pw = _random_password()
    auth.register_user("admin-user", admin_pw, "admin")
    auth.register_user("viewer-user", viewer_pw, "viewer")

    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
        failure_threshold=3,
        cooldown_seconds=30.0,
    )

    @secure_action(policy, expected_action="delete_user", log_hmac_key=hmac_key)
    def delete_user(request: Mapping[str, Any]) -> dict[str, Any]:
        return {"allowed": True, "status_code": 200, "message": "deleted"}

    with patch("security.auth.time.monotonic", clock):
        admin_tok = auth.login("admin-user", admin_pw, network_id="198.51.100.1")
        viewer_tok = auth.login("viewer-user", viewer_pw, network_id="198.51.100.2")
        assert admin_tok is not None and viewer_tok is not None

        # 1. Missing/unknown token -> 401 unauthenticated.
        res_unauth = delete_user(
            {"action": "delete_user"},
            identity=auth.verify_session("bogus-token", network_id="203.0.113.1"),
        )
        assert res_unauth["status_code"] == 401
        assert res_unauth["error"] == "unauthenticated"

        # 2. Valid authentication + active session, wrong role -> 403 forbidden (AuthZ!).
        res_forbidden = delete_user(
            {"action": "delete_user"},
            identity=auth.verify_session(viewer_tok, network_id="198.51.100.2"),
        )
        assert res_forbidden["status_code"] == 403
        assert res_forbidden["error"] == "forbidden"

        # 3. Valid authentication + active session + admin role -> 200 allowed.
        res_ok = delete_user(
            {"action": "delete_user"},
            identity=auth.verify_session(admin_tok, network_id="198.51.100.1"),
        )
        assert res_ok["status_code"] == 200

        # 4. Revoked session -> 401 inactive_session.
        auth.logout(admin_tok)
        res_inactive = delete_user(
            {"action": "delete_user"},
            identity=auth.verify_session(admin_tok, network_id="198.51.100.1"),
        )
        assert res_inactive["status_code"] == 401
        assert res_inactive["error"] == "inactive_session"


def test_session_eviction_prefers_inactive_records() -> None:
    """When max_sessions is reached, expired/revoked entries are evicted first."""
    auth = AuthService(max_sessions=2, log_hmac_key=secrets.token_bytes(32))
    pw = _random_password()
    auth.register_user("alice", pw, "admin")

    t1 = auth.login("alice", pw)
    t2 = auth.login("alice", pw)
    assert t1 is not None and t2 is not None
    auth.logout(t1)

    t3 = auth.login("alice", pw)
    assert t3 is not None
    assert len(auth._sessions) == 2
    assert auth.verify_session(t2).session_active is True
    assert auth.verify_session(t3).session_active is True


def test_auth_logs_never_expose_passwords_tokens_or_raw_identifiers(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Auth audit logs are valid JSON and never emit secrets, tokens, or raw PII."""
    caplog.set_level(logging.INFO, logger="security.auth")
    auth = AuthService(log_hmac_key=secrets.token_bytes(32))
    pw = _random_password()
    raw_user = "alice@example.com"
    raw_net = "198.51.100.77"

    auth.register_user(raw_user, pw, "admin")
    token = auth.login(raw_user, pw, network_id=raw_net)
    assert token is not None
    token_digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    auth.verify_session(token, network_id=raw_net)
    auth.logout(token)

    log_text = caplog.text
    assert pw not in log_text
    assert token not in log_text
    assert token_digest not in log_text
    assert raw_user not in log_text
    assert raw_net not in log_text
    assert "scrypt$" not in log_text

    for record in caplog.records:
        parsed = json.loads(record.getMessage())
        assert "event" in parsed
        assert "reason" in parsed
