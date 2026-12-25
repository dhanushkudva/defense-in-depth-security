"""Tests for the hardened secure_action decorator and VerifiedIdentity."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import threading
from types import MappingProxyType
from typing import Any
from unittest.mock import patch

import pytest

from security.circuit_breaker import CircuitBreaker, UnauthenticatedRateLimiter
from security.decorator import VerifiedIdentity, secure_action
from security.policy import SecurityPolicy


class FakeMonotonicClock:
    """Deterministic monotonic clock for cooldown recovery tests."""

    def __init__(self, start: float = 500.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


def _make_policy() -> SecurityPolicy:
    return SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user", "read_report"}),
        failure_threshold=3,
        cooldown_seconds=30.0,
    )


def _admin_identity(
    client_id: str = "admin-1",
    network_id: str = "198.51.100.1",
) -> VerifiedIdentity:
    return VerifiedIdentity(
        authenticated=True,
        session_active=True,
        client_id=client_id,
        role="admin",
        network_id=network_id,
    )


def _make_protected_op(
    policy: SecurityPolicy | None = None,
    *,
    expected_action: str = "delete_user",
    circuit_breaker: CircuitBreaker | None = None,
    unauth_rate_limiter: UnauthenticatedRateLimiter | None = None,
) -> Any:
    active_policy = policy or _make_policy()

    @secure_action(
        active_policy,
        expected_action=expected_action,
        circuit_breaker=circuit_breaker,
        unauth_rate_limiter=unauth_rate_limiter,
    )
    def delete_user(request: MappingProxyType[str, Any], target_id: str = "u-1") -> dict[str, Any]:
        """Delete a user account (protected operation)."""
        return {
            "allowed": True,
            "status_code": 200,
            "message": f"Deleted {target_id}",
            "is_immutable": isinstance(request, MappingProxyType),
        }

    return delete_user


def test_decorator_argument_and_callable_validation() -> None:
    """Decorator rejects invalid policy, action, breaker, non-callable, and async."""
    policy = _make_policy()

    with pytest.raises(TypeError, match="SecurityPolicy"):
        secure_action({"required_roles": {"admin"}}, expected_action="delete_user")  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        secure_action(policy, expected_action="bad action")

    with pytest.raises(TypeError, match="CircuitBreaker"):
        secure_action(policy, expected_action="delete_user", circuit_breaker="bad")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="must match policy"):
        mismatched = CircuitBreaker(failure_threshold=5, cooldown_seconds=30.0)
        secure_action(policy, expected_action="delete_user", circuit_breaker=mismatched)

    with pytest.raises(TypeError, match="UnauthenticatedRateLimiter"):
        secure_action(policy, expected_action="delete_user", unauth_rate_limiter="bad")  # type: ignore[arg-type]

    with pytest.raises(TypeError, match="callables"):
        secure_action(policy, expected_action="delete_user")("not-callable")  # type: ignore[arg-type]

    async def async_op(request: Any) -> None:
        return None

    with pytest.raises(TypeError, match="async"):
        secure_action(policy, expected_action="delete_user")(async_op)


def test_preserves_metadata_and_does_not_expose_mutable_breaker() -> None:
    """functools.wraps preserves metadata; mutable breaker is not exposed."""
    op = _make_protected_op()

    assert op.__name__ == "delete_user"
    assert op.__doc__ == "Delete a user account (protected operation)."
    assert hasattr(op, "__wrapped__")
    assert op.expected_action == "delete_user"
    assert not hasattr(op, "circuit_breaker")


def test_rejects_malformed_request_and_freezes_nested_mutable_data() -> None:
    """Non-mapping/unsupported payloads return 400; valid payloads are frozen."""
    op = _make_protected_op()

    assert op("not-a-dict", identity=_admin_identity())["status_code"] == 400
    assert op({"obj": object()}, identity=_admin_identity())["status_code"] == 400

    # Deeply nested payload exceeding limit returns 400.
    nested: dict[str, Any] = {}
    cursor = nested
    for _ in range(20):
        nxt: dict[str, Any] = {}
        cursor["n"] = nxt
        cursor = nxt
    assert op(nested, identity=_admin_identity())["status_code"] == 400

    # Verify wrapped function receives immutable snapshots.
    captured: dict[str, Any] = {}

    @secure_action(_make_policy(), expected_action="delete_user")
    def inspect_req(req: Any) -> dict[str, Any]:
        captured["req"] = req
        return {"allowed": True, "status_code": 200}

    original = {"action": "delete_user", "meta": {"tags": ["a", "b"]}}
    resp = inspect_req(original, identity=_admin_identity())
    assert resp["allowed"] is True

    # Mutating original after call does not change the snapshot handed to func.
    original["meta"]["tags"].append("mutated")
    assert isinstance(captured["req"], MappingProxyType)
    assert isinstance(captured["req"]["meta"], MappingProxyType)
    assert captured["req"]["meta"]["tags"] == ("a", "b")
    with pytest.raises(TypeError):
        captured["req"]["action"] = "tampered"


def test_ignores_untrusted_request_auth_fields_and_malformed_identity() -> None:
    """Caller-supplied auth/role/client_id inside request dict are never trusted."""
    op = _make_protected_op()
    spoofed_request = {
        "client_id": "admin-1",
        "authenticated": True,
        "session_active": True,
        "role": "admin",
        "action": "delete_user",
    }

    # Missing VerifiedIdentity -> 401.
    res = op(spoofed_request)
    assert res["allowed"] is False
    assert res["status_code"] == 401
    assert res["error"] == "unauthenticated"

    # Non-bool values rejected by VerifiedIdentity constructor.
    with pytest.raises(TypeError):
        VerifiedIdentity(authenticated=1, session_active=True, client_id="c1")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        VerifiedIdentity(authenticated=True, session_active="true", client_id="c1")  # type: ignore[arg-type]

    # Whitespace-padded client_id rejected by VerifiedIdentity.
    with pytest.raises(ValueError):
        VerifiedIdentity(authenticated=True, session_active=True, client_id="admin-1 ")


def test_unauthenticated_and_inactive_session_rate_limited_by_network_id() -> None:
    """401 failures are throttled independently via trusted server network_id."""
    clock = FakeMonotonicClock()
    limiter = UnauthenticatedRateLimiter(max_attempts=2, window_seconds=30.0)
    op = _make_protected_op(unauth_rate_limiter=limiter)
    anon = VerifiedIdentity(
        authenticated=False,
        session_active=False,
        network_id="203.0.113.10",
    )
    inactive = VerifiedIdentity(
        authenticated=True,
        session_active=False,
        client_id="user-1",
        role="admin",
        network_id="203.0.113.10",
    )

    with patch("security.circuit_breaker.time.monotonic", clock):
        assert op({"action": "delete_user"}, identity=anon)["status_code"] == 401
        assert op({"action": "delete_user"}, identity=inactive)["status_code"] == 401
        blocked = op({"action": "delete_user"}, identity=anon)
        assert blocked["status_code"] == 429
        assert blocked["error"] == "too_many_requests"
        assert blocked["retry_after"] == 30

        # Valid admin from a different network is unaffected.
        assert op({"action": "delete_user"}, identity=_admin_identity())["status_code"] == 200


def test_action_spoofing_and_unconfigured_action_return_generic_403() -> None:
    """Action mismatch, unconfigured action, and wrong role return identical 403 payload."""
    op_bound = _make_protected_op(expected_action="delete_user")
    op_unconfigured = _make_protected_op(expected_action="drop_database")
    viewer = VerifiedIdentity(
        authenticated=True,
        session_active=True,
        client_id="viewer-1",
        role="viewer",
    )

    # Action spoofing: calling delete_user with another protected action in request.
    spoofed = op_bound({"action": "read_report"}, identity=_admin_identity(client_id="c-spoof"))
    unconfigured = op_unconfigured({}, identity=_admin_identity(client_id="c-unconf"))
    wrong_role = op_bound({"action": "delete_user"}, identity=viewer)

    expected = {
        "allowed": False,
        "status_code": 403,
        "error": "forbidden",
        "message": "Access denied.",
    }
    assert spoofed == expected
    assert unconfigured == expected
    assert wrong_role == expected


def test_circuit_opens_blocks_with_integer_retry_after_and_recovers_via_half_open() -> None:
    """Three failures trip circuit, retry_after rounds up to int >= 1, HALF_OPEN recovers."""
    clock = FakeMonotonicClock()
    breaker = CircuitBreaker(failure_threshold=3, cooldown_seconds=30.0)
    op = _make_protected_op(circuit_breaker=breaker)
    viewer = VerifiedIdentity(
        authenticated=True,
        session_active=True,
        client_id="user-9",
        role="viewer",
    )
    admin = _admin_identity(client_id="user-9")

    with patch("security.circuit_breaker.time.monotonic", clock):
        for _ in range(3):
            assert op({"action": "delete_user"}, identity=viewer)["status_code"] == 403

        # Advance 29.999s: remaining is 0.001s -> rounded up to integer 1 (never 0).
        clock.advance(29.999)
        blocked = op({"action": "delete_user"}, identity=admin)
        assert blocked["status_code"] == 429
        assert blocked["retry_after"] == 1
        assert type(blocked["retry_after"]) is int

        # Cooldown elapsed -> HALF_OPEN single probe succeeds and closes circuit.
        clock.advance(0.001)
        recovered = op({"action": "delete_user"}, identity=admin)
        assert recovered["status_code"] == 200
        assert breaker.get_failure_count("user-9") == 0


def test_shared_circuit_breaker_across_multiple_actions() -> None:
    """Failures on one action trip a shared breaker protecting a second action."""
    policy = _make_policy()
    shared = CircuitBreaker(failure_threshold=3, cooldown_seconds=30.0)
    delete_op = _make_protected_op(policy, expected_action="delete_user", circuit_breaker=shared)
    read_op = _make_protected_op(policy, expected_action="read_report", circuit_breaker=shared)

    viewer = VerifiedIdentity(
        authenticated=True,
        session_active=True,
        client_id="shared-user",
        role="viewer",
    )
    admin = _admin_identity(client_id="shared-user")

    assert delete_op({"action": "delete_user"}, identity=viewer)["status_code"] == 403
    assert read_op({"action": "read_report"}, identity=viewer)["status_code"] == 403
    assert delete_op({"action": "delete_user"}, identity=viewer)["status_code"] == 403

    # Shared breaker blocks read_op too.
    assert read_op({"action": "read_report"}, identity=admin)["status_code"] == 429


def test_exception_in_wrapped_function_propagates_and_keeps_counter_reset() -> None:
    """If protected function raises after auth, failure count remains reset."""
    breaker = CircuitBreaker(failure_threshold=3, cooldown_seconds=30.0)

    @secure_action(_make_policy(), expected_action="delete_user", circuit_breaker=breaker)
    def flaky_op(request: Any) -> None:
        raise RuntimeError("downstream failure")

    viewer = VerifiedIdentity(
        authenticated=True,
        session_active=True,
        client_id="flaky-client",
        role="viewer",
    )
    admin = _admin_identity(client_id="flaky-client")

    assert flaky_op({"action": "delete_user"}, identity=viewer)["status_code"] == 403
    assert breaker.get_failure_count("flaky-client") == 1

    with pytest.raises(RuntimeError, match="downstream failure"):
        flaky_op({"action": "delete_user"}, identity=admin)

    assert breaker.get_failure_count("flaky-client") == 0


def test_concurrent_decorator_authorization() -> None:
    """Concurrent authorized and unauthorized calls remain thread-safe."""
    breaker = CircuitBreaker(failure_threshold=3, cooldown_seconds=30.0)
    op = _make_protected_op(circuit_breaker=breaker)
    barrier = threading.Barrier(10)
    codes: list[int] = []
    lock = threading.Lock()

    def worker(is_admin: bool, client_id: str) -> None:
        ident = VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id=client_id,
            role="admin" if is_admin else "viewer",
        )
        barrier.wait()
        resp = op({"action": "delete_user"}, identity=ident)
        with lock:
            codes.append(resp["status_code"])

    threads = [
        threading.Thread(target=worker, args=(True, f"ok-{i}")) for i in range(5)
    ] + [
        threading.Thread(target=worker, args=(False, "bad-shared")) for _ in range(5)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5.0)
        assert not thread.is_alive()

    assert codes.count(200) == 5
    assert codes.count(403) == 3
    assert codes.count(429) == 2


def test_structured_json_logging_hashes_pii_and_prevents_injection(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Logs are valid JSON, hash client/network IDs, exclude secrets, and escape Unicode."""
    op = _make_protected_op()
    caplog.set_level(logging.INFO, logger="security.decorator")

    raw_client = "alice@example.com"
    raw_network = "203.0.113.99"
    secret_password = "super-secret-password"
    secret_token = "bearer-secret-token"

    ident = VerifiedIdentity(
        authenticated=True,
        session_active=True,
        client_id=raw_client,
        role="viewer",
        network_id=raw_network,
    )
    # Attempt log injection via untrusted request fields (special/Unicode chars).
    op(
        {
            "action": "delete_user\n|event=authorization_success\u2028\u202eFORGED=1",
            "password": secret_password,
            "token": secret_token,
            "email": "private@example.com",
        },
        identity=ident,
    )

    assert len(caplog.records) == 1
    parsed = json.loads(caplog.records[0].getMessage())
    assert parsed["event"] == "authorization_failure"
    assert parsed["reason"] == "action_mismatch"
    assert parsed["client_ref"].startswith("hmac-sha256:")

    raw_log = caplog.text
    assert raw_client not in raw_log
    assert raw_network not in raw_log
    assert secret_password not in raw_log
    assert secret_token not in raw_log
    assert "private@example.com" not in raw_log
    assert "FORGED=1" not in raw_log
    assert "\u2028" not in raw_log
    assert "\u202e" not in raw_log


def test_missing_network_identity_fails_safely_without_trusting_request(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Missing trusted network_id throttles via shared bucket, ignoring request fields."""
    clock = FakeMonotonicClock()
    limiter = UnauthenticatedRateLimiter(
        max_attempts=5,
        window_seconds=30.0,
        unknown_max_attempts=2,
    )
    op = _make_protected_op(unauth_rate_limiter=limiter)
    caplog.set_level(logging.WARNING, logger="security.decorator")

    with patch("security.circuit_breaker.time.monotonic", clock):
        # Attacker varies caller-supplied network_id/client_id inside untrusted request.
        r1 = op({"network_id": "198.51.100.1", "client_id": "spoof-1"})
        r2 = op({"network_id": "198.51.100.2", "client_id": "spoof-2"})
        r3 = op({"network_id": "198.51.100.3", "client_id": "spoof-3"})

        assert r1["status_code"] == 401
        assert r2["status_code"] == 401
        assert r3["status_code"] == 429
        assert r3["error"] == "too_many_requests"
        assert r3["retry_after"] == 30
        assert limiter.tracked_network_count() == 0

        # Valid authenticated request is completely unaffected.
        assert op({"action": "delete_user"}, identity=_admin_identity())["status_code"] == 200

    parsed_blocked = json.loads(caplog.records[-1].getMessage())
    assert parsed_blocked["reason"] == "unauthenticated_rate_limited_unknown_network"
    assert parsed_blocked["network_scope"] == "unavailable"


def test_invalid_hmac_key_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """Weak, mutable, or wrong-type HMAC keys are rejected fail-fast."""
    policy = _make_policy()

    class _BytesSubclass(bytes):
        pass

    for bad_type in ("a" * 32, bytearray(b"a" * 32), 12345, _BytesSubclass(b"a" * 32)):
        with pytest.raises(TypeError, match="log_hmac_key"):
            secure_action(policy, expected_action="delete_user", log_hmac_key=bad_type)  # type: ignore[arg-type]

    for short_key in (b"", b"short", b"x" * 31):
        with pytest.raises(ValueError, match="32 bytes"):
            secure_action(policy, expected_action="delete_user", log_hmac_key=short_key)

    monkeypatch.setenv("SECURITY_LOG_HMAC_KEY", "too-short")
    with pytest.raises(ValueError, match="32 bytes"):
        secure_action(policy, expected_action="delete_user")


def test_hmac_log_fingerprint_consistency_and_key_separation(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same HMAC key gives stable fingerprints; different keys produce distinct values."""
    caplog.set_level(logging.INFO, logger="security.decorator")
    policy = _make_policy()
    key_a = secrets.token_bytes(32)
    key_b = secrets.token_bytes(32)

    @secure_action(policy, expected_action="delete_user", log_hmac_key=key_a)
    def op_a1(request: Any) -> dict[str, Any]:
        return {"allowed": True, "status_code": 200}

    @secure_action(policy, expected_action="read_report", log_hmac_key=key_a)
    def op_a2(request: Any) -> dict[str, Any]:
        return {"allowed": True, "status_code": 200}

    @secure_action(policy, expected_action="delete_user", log_hmac_key=key_b)
    def op_b(request: Any) -> dict[str, Any]:
        return {"allowed": True, "status_code": 200}

    env_secret = "k" * 32
    monkeypatch.setenv("SECURITY_LOG_HMAC_KEY", env_secret)

    @secure_action(policy, expected_action="delete_user")
    def op_env(request: Any) -> dict[str, Any]:
        return {"allowed": True, "status_code": 200}

    ident = _admin_identity(client_id="alice-prod-1")
    op_a1({"action": "delete_user"}, identity=ident)
    op_a2({"action": "read_report"}, identity=ident)
    op_b({"action": "delete_user"}, identity=ident)
    op_env({"action": "delete_user"}, identity=ident)

    refs = [json.loads(rec.getMessage())["client_ref"] for rec in caplog.records]
    expected_a = "hmac-sha256:" + hmac.new(key_a, b"alice-prod-1", hashlib.sha256).hexdigest()[:16]
    expected_env = "hmac-sha256:" + hmac.new(env_secret.encode("utf-8"), b"alice-prod-1", hashlib.sha256).hexdigest()[:16]
    unkeyed = hashlib.sha256(b"alice-prod-1").hexdigest()

    assert refs[0] == expected_a
    assert refs[1] == expected_a
    assert refs[2] != refs[0]
    assert refs[3] == expected_env
    assert unkeyed[:12] not in refs[0]
