"""Tests for Network, Host, and Application layered security controls."""

from __future__ import annotations

from collections.abc import Mapping
import json
import logging
import secrets
from typing import Any
from unittest.mock import patch

from cryptography.fernet import Fernet
import pytest

from security import (
    AuthService,
    HostConfigurationError,
    SecurityPolicy,
    SourceRateLimiter,
    VerifiedIdentity,
    assert_host_ready,
    secure_action,
    secure_layered_action,
    validate_host_environment,
)


class FakeMonotonicClock:
    """Deterministic monotonic clock for fast rate-limit window tests."""

    def __init__(self, start: float = 2000.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


def _valid_prod_env() -> dict[str, str]:
    return {
        "APP_ENV": "production",
        "DEBUG": "False",
        "SECURITY_VAULT_KEY": Fernet.generate_key().decode("ascii"),
        "SECURITY_SIGNER_KEY": secrets.token_urlsafe(32),
        "SECURITY_LOG_HMAC_KEY": secrets.token_urlsafe(32),
    }


def _policy() -> SecurityPolicy:
    return SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
        failure_threshold=3,
        cooldown_seconds=30.0,
    )


def test_network_rate_limit_threshold_and_window_recovery(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Allows 5 req / 10s per source, blocks 6th with 429, recovers after 10s."""
    caplog.set_level(logging.WARNING, logger="security.layers.network")
    clock = FakeMonotonicClock()
    log_key = secrets.token_bytes(32)
    limiter = SourceRateLimiter(log_hmac_key=log_key)

    assert limiter.max_requests == 5
    assert limiter.window_seconds == 10.0

    with patch("security.circuit_breaker.time.monotonic", clock):
        source = "198.51.100.42"
        for _ in range(5):
            assert limiter.check_source(source) is None

        blocked = limiter.check_source(source)
        assert blocked is not None
        assert blocked["allowed"] is False
        assert blocked["status_code"] == 429
        assert blocked["error"] == "rate_limit_exceeded"
        assert blocked["retry_after"] == 10

        # Different source is unaffected.
        assert limiter.check_source("198.51.100.99") is None

        # Invalid source identifier returns 400 cleanly.
        invalid = limiter.check_source("bad source\n")
        assert invalid is not None and invalid["status_code"] == 400

        # Window elapses -> allowed again.
        clock.advance(10.0)
        assert limiter.check_source(source) is None

    # Raw source IP never appears in logs.
    assert "198.51.100.42" not in caplog.text
    parsed = json.loads(caplog.records[0].getMessage())
    assert parsed["source_ref"].startswith("hmac-sha256:")


def test_network_limiter_bounds_tracked_sources() -> None:
    """Stored source records remain bounded to max_sources."""
    limiter = SourceRateLimiter(max_requests=5, window_seconds=10.0, max_sources=3)
    for i in range(10):
        limiter.check_source(f"203.0.113.{i}")
    assert limiter.tracked_source_count() == 3


def test_rate_limiting_runs_strictly_before_authentication() -> None:
    """6th request from a source is rejected with 429 before identity_provider runs."""
    clock = FakeMonotonicClock()
    limiter = SourceRateLimiter(max_requests=5, window_seconds=10.0)
    auth_calls = 0

    @secure_layered_action(
        _policy(),
        expected_action="delete_user",
        required_capability="users:delete",
        network_limiter=limiter,
    )
    def delete_user(request: Mapping[str, Any]) -> dict[str, Any]:
        return {"allowed": True, "status_code": 200}

    def auth_provider() -> VerifiedIdentity:
        nonlocal auth_calls
        auth_calls += 1
        return VerifiedIdentity(
            authenticated=False,
            session_active=False,
            network_id="203.0.113.5",
        )

    with patch("security.circuit_breaker.time.monotonic", clock):
        for _ in range(5):
            r = delete_user(
                {"action": "delete_user"},
                source_id="203.0.113.5",
                identity_provider=auth_provider,
            )
            assert r["status_code"] == 401

        assert auth_calls == 5
        sixth = delete_user(
            {"action": "delete_user"},
            source_id="203.0.113.5",
            identity_provider=auth_provider,
        )
        assert sixth["status_code"] == 429
        assert sixth["error"] == "rate_limit_exceeded"
        assert auth_calls == 5  # AuthN was NOT invoked on the 6th call!


def test_host_validation_rejects_debug_in_production_and_never_logs_secrets(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """DEBUG=True in production fails closed with exit_code=1 and secret-free logs."""
    caplog.set_level(logging.INFO, logger="security.layers.host")
    env = _valid_prod_env()
    env["DEBUG"] = "True"

    result = validate_host_environment(env)
    assert result.ok is False
    assert result.exit_code == 1
    assert "debug_enabled_in_production" in result.errors

    with pytest.raises(HostConfigurationError):
        assert_host_ready(env)

    # Valid production env succeeds.
    env["DEBUG"] = "false"
    ok_res = validate_host_environment(env)
    assert ok_res.ok is True
    assert ok_res.exit_code == 0
    assert ok_res.vault_ready is True

    # Ensure zero secret values ever appear in logs.
    log_text = caplog.text
    for secret_var in ("SECURITY_VAULT_KEY", "SECURITY_SIGNER_KEY", "SECURITY_LOG_HMAC_KEY"):
        assert env[secret_var] not in log_text


def test_host_validation_rejects_missing_or_invalid_security_config() -> None:
    """Missing APP_ENV, invalid DEBUG, missing keys, and invalid vault key all fail closed."""
    missing = validate_host_environment({})
    assert missing.ok is False
    assert missing.exit_code == 1
    assert "missing_app_env" in missing.errors
    assert "missing_env:SECURITY_VAULT_KEY" in missing.errors
    assert "missing_env:SECURITY_SIGNER_KEY" in missing.errors
    assert "missing_env:SECURITY_LOG_HMAC_KEY" in missing.errors

    env = _valid_prod_env()
    env["SECURITY_VAULT_KEY"] = "not-a-fernet-key"
    env["SECURITY_SIGNER_KEY"] = "short"
    env["SECURITY_LOG_HMAC_KEY"] = "short"
    env["DEBUG"] = "maybe"
    bad = validate_host_environment(env)
    assert bad.ok is False
    assert bad.exit_code == 1
    assert bad.vault_ready is False
    assert "invalid_debug_flag" in bad.errors
    assert "invalid_key:SECURITY_VAULT_KEY" in bad.errors
    assert "invalid_key:SECURITY_SIGNER_KEY" in bad.errors
    assert "invalid_key:SECURITY_LOG_HMAC_KEY" in bad.errors

    # DEBUG=True is permitted in development when keys are valid.
    dev_env = _valid_prod_env()
    dev_env["APP_ENV"] = "development"
    dev_env["DEBUG"] = "true"
    assert validate_host_environment(dev_env).ok is True


def test_capability_enforcement_least_privilege_and_spoof_rejection() -> None:
    """Missing or spoofed request capabilities return 403; exact capability returns 200."""
    # Mutable capabilities container rejected by VerifiedIdentity.
    with pytest.raises(TypeError, match="frozenset"):
        VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id="c1",
            role="admin",
            capabilities={"users:delete"},  # type: ignore[arg-type]
        )

    @secure_layered_action(
        _policy(),
        expected_action="delete_user",
        required_capability="users:delete",
        network_limiter=SourceRateLimiter(max_requests=20, window_seconds=10.0),
    )
    def delete_user(request: Mapping[str, Any]) -> dict[str, Any]:
        return {"allowed": True, "status_code": 200}

    # Authenticated admin WITHOUT required capability -> 403 (even if request claims it).
    no_cap = VerifiedIdentity(
        authenticated=True,
        session_active=True,
        client_id="admin-nocap",
        role="admin",
        capabilities=frozenset({"users:read"}),
    )
    denied = delete_user(
        {"action": "delete_user", "capabilities": ["users:delete"], "scopes": ["users:delete"]},
        source_id="198.51.100.1",
        identity=no_cap,
    )
    assert denied == {
        "allowed": False,
        "status_code": 403,
        "error": "forbidden",
        "message": "Access denied.",
    }

    # Unauthenticated -> 401 preserved even when capability is required.
    unauth = delete_user(
        {"action": "delete_user"},
        source_id="198.51.100.2",
        identity=VerifiedIdentity(authenticated=False, session_active=False),
    )
    assert unauth["status_code"] == 401

    # Valid admin WITH exact capability -> 200.
    with_cap = VerifiedIdentity(
        authenticated=True,
        session_active=True,
        client_id="admin-cap",
        role="admin",
        capabilities=frozenset({"users:delete"}),
    )
    allowed = delete_user(
        {"action": "delete_user"},
        source_id="198.51.100.3",
        identity=with_cap,
    )
    assert allowed["status_code"] == 200


def test_integration_with_auth_service_and_secure_action() -> None:
    """Full integration: AuthService -> VerifiedIdentity (+capability) -> secure_layered_action."""
    log_key = secrets.token_bytes(32)
    auth = AuthService(session_ttl_seconds=60.0, log_hmac_key=log_key)
    pw = secrets.token_urlsafe(16)
    auth.register_user("alice", pw, role="admin")
    token = auth.login("alice", pw, network_id="198.51.100.10")
    assert token is not None

    @secure_action(
        _policy(),
        expected_action="delete_user",
        required_capability="users:delete",
        log_hmac_key=log_key,
    )
    def delete_user(request: Mapping[str, Any]) -> dict[str, Any]:
        return {"allowed": True, "status_code": 200}

    base = auth.verify_session(token, network_id="198.51.100.10")
    # Without capability -> 403.
    assert delete_user({"action": "delete_user"}, identity=base)["status_code"] == 403

    # With server-assigned capability -> 200.
    enriched = VerifiedIdentity(
        authenticated=base.authenticated,
        session_active=base.session_active,
        client_id=base.client_id,
        role=base.role,
        network_id=base.network_id,
        capabilities=frozenset({"users:delete"}),
    )
    assert delete_user({"action": "delete_user"}, identity=enriched)["status_code"] == 200

    # After logout -> 401 inactive_session preserved.
    auth.logout(token)
    logged_out = auth.verify_session(token, network_id="198.51.100.10")
    res = delete_user({"action": "delete_user"}, identity=logged_out)
    assert res["status_code"] == 401
    assert res["error"] == "inactive_session"
