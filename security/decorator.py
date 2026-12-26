"""Defense-in-Depth security decorator enforcing verified identity, RBAC, and throttling.

Layer order:
    Request Snapshot Validation -> Unauthenticated Rate Limit & Authentication ->
    Session Validation -> Circuit Breaker (incl. HALF_OPEN single probe) ->
    Expected Action Binding & Policy Check -> Role Authorization ->
    Protected Operation (receives immutable request snapshot)
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import wraps
import hashlib
import hmac
import inspect
import json
import logging
import math
import os
import secrets
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .audit import SecurityAuditLogger

from .circuit_breaker import (
    CircuitBreaker,
    UnauthenticatedRateLimiter,
)
from .policy import (
    SecurityPolicy,
    validate_client_id,
    validate_identifier,
)

logger = logging.getLogger("security.decorator")

_MAX_SNAPSHOT_DEPTH = 16
_MIN_HMAC_KEY_BYTES = 32
_LOG_HMAC_ENV_VAR = "SECURITY_LOG_HMAC_KEY"


@dataclass(frozen=True)
class VerifiedIdentity:
    """Server-verified identity and session context.

    Must be constructed by a trusted server-side authentication layer (for
    example, a cryptographic token verifier or session store lookup), never
    directly from untrusted client request payloads.
    """

    authenticated: bool
    session_active: bool
    client_id: str | None = None
    role: str | None = None
    network_id: str | None = None
    capabilities: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if type(self.authenticated) is not bool:
            raise TypeError("authenticated must be an exact bool.")
        if type(self.session_active) is not bool:
            raise TypeError("session_active must be an exact bool.")
        if self.client_id is not None:
            validate_client_id(self.client_id, field_name="client_id")
        if self.role is not None:
            validate_identifier(self.role, field_name="role")
        if self.network_id is not None:
            validate_client_id(self.network_id, field_name="network_id")
        if type(self.capabilities) is not frozenset:
            raise TypeError(
                "capabilities must be an exact frozenset[str], "
                f"got {type(self.capabilities).__name__}."
            )
        for cap in self.capabilities:
            validate_identifier(cap, field_name="capability")


def validate_log_hmac_key(key: object) -> bytes:
    """Validate that an audit-log HMAC key is exact immutable bytes (>= 32 bytes)."""
    if type(key) is not bytes:
        raise TypeError(
            f"log_hmac_key must be exact immutable bytes, got {type(key).__name__}."
        )
    if len(key) < _MIN_HMAC_KEY_BYTES:
        raise ValueError(
            f"log_hmac_key must be at least {_MIN_HMAC_KEY_BYTES} bytes long."
        )
    return key


def _resolve_log_hmac_key(log_hmac_key: bytes | None) -> bytes:
    """Resolve and validate the HMAC key from argument, env var, or CSPRNG."""
    if log_hmac_key is not None:
        return validate_log_hmac_key(log_hmac_key)

    env_key = os.environ.get(_LOG_HMAC_ENV_VAR)
    if env_key is not None:
        try:
            encoded = env_key.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"{_LOG_HMAC_ENV_VAR} must be valid UTF-8."
            ) from exc
        return validate_log_hmac_key(encoded)

    # Ephemeral per-decorator CSPRNG fallback: never hardcode a static secret.
    return secrets.token_bytes(_MIN_HMAC_KEY_BYTES)


def _hmac_identifier(value: str | None, key: bytes) -> str | None:
    """Return a keyed truncated HMAC-SHA256 fingerprint for audit logs."""
    if value is None:
        return None
    digest = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest[:16]}"


def _freeze_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively convert mutable containers into immutable snapshots."""
    if depth > _MAX_SNAPSHOT_DEPTH:
        raise ValueError("Request nesting exceeds maximum allowed depth.")

    if value is None or type(value) in (str, int, float, bool, bytes):
        return value
    if isinstance(value, Mapping):
        return MappingProxyType(
            {k: _freeze_value(v, depth=depth + 1) for k, v in value.items()}
        )
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item, depth=depth + 1) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_value(item, depth=depth + 1) for item in value)
    raise TypeError(
        f"Unsupported mutable or non-primitive request value: {type(value).__name__}."
    )


def _retry_after_seconds(seconds: float) -> int:
    """Convert a positive remaining cooldown float to RFC 9110 integer seconds."""
    return max(1, math.ceil(seconds))


def _build_denial(
    *,
    status_code: int,
    error: str,
    message: str,
    retry_after: int | None = None,
) -> dict[str, Any]:
    """Construct a consistent fail-fast denial response payload."""
    response: dict[str, Any] = {
        "allowed": False,
        "status_code": status_code,
        "error": error,
        "message": message,
    }
    if retry_after is not None:
        response["retry_after"] = retry_after
    return response


def _build_forbidden() -> dict[str, Any]:
    """Return a uniform 403 response that does not disclose protected action names."""
    return _build_denial(
        status_code=403,
        error="forbidden",
        message="Access denied.",
    )


def _log_event(
    level: int,
    outcome: str,
    *,
    hmac_key: bytes,
    operation: str,
    expected_action: str,
    reason: str,
    client_id: str | None = None,
    network_id: str | None = None,
    network_unavailable: bool = False,
    role: str | None = None,
    failures: int | None = None,
    retry_after: int | None = None,
    suppressed_attempts: int | None = None,
) -> None:
    """Emit a structured JSON audit log free of raw PII, secrets, or log injection.

    Uses HMAC-SHA256 with a securely configured key for identifier fingerprints,
    and ``ensure_ascii=True`` to neutralize newlines, pipes, quotes, ANSI escapes,
    Unicode line terminators, and BiDi override characters structurally.
    """
    payload: dict[str, Any] = {
        "event": f"authorization_{outcome}",
        "operation": operation,
        "expected_action": expected_action,
        "reason": reason,
    }
    if client_id is not None:
        payload["client_ref"] = _hmac_identifier(client_id, hmac_key)
    if network_id is not None:
        payload["network_ref"] = _hmac_identifier(network_id, hmac_key)
    elif network_unavailable:
        payload["network_scope"] = "unavailable"
    if role is not None:
        payload["role"] = role
    if failures is not None:
        payload["failures"] = failures
    if retry_after is not None:
        payload["retry_after"] = retry_after
    if suppressed_attempts is not None:
        payload["suppressed_attempts"] = suppressed_attempts

    logger.log(level, json.dumps(payload, separators=(",", ":"), ensure_ascii=True))


def secure_action(
    policy: SecurityPolicy,
    expected_action: str,
    circuit_breaker: CircuitBreaker | None = None,
    unauth_rate_limiter: UnauthenticatedRateLimiter | None = None,
    log_hmac_key: bytes | None = None,
    required_capability: str | None = None,
    audit_logger: SecurityAuditLogger | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorate a synchronous function with layered Defense-in-Depth controls.

    Args:
        policy: Validated, immutable ``SecurityPolicy`` instance.
        expected_action: Explicit action identifier bound to the decorated
            function to prevent action-spoofing / confused-deputy attacks.
        circuit_breaker: Optional ``CircuitBreaker`` instance (must match
            ``policy.failure_threshold`` and ``policy.cooldown_seconds``).
        unauth_rate_limiter: Optional ``UnauthenticatedRateLimiter`` keyed by
            trusted ``VerifiedIdentity.network_id`` (or a fail-safe shared
            unknown-network bucket when unavailable).
        log_hmac_key: Optional exact immutable ``bytes`` key (>= 32 bytes) used
            for HMAC-SHA256 audit log fingerprints. Falls back to the
            ``SECURITY_LOG_HMAC_KEY`` environment variable, or an ephemeral
            CSPRNG key when neither is configured.
        required_capability: Optional explicit capability/scope that must be
            present on ``VerifiedIdentity.capabilities`` (least privilege).
            Never read from untrusted request payloads.
        audit_logger: Optional ``SecurityAuditLogger`` instance to record
            tamper-evident security audit events separately from app logs.
            To correlate pseudonymous ``client_ref``/``network_ref`` values
            between ``security.decorator`` logs and ``SecurityAuditLogger``
            records, configure the same ``SECURITY_LOG_HMAC_KEY`` (or pass the
            same explicit key bytes to both).

    Raises:
        TypeError: If arguments have invalid types or a coroutine function is
            decorated.
        ValueError: If ``expected_action``, ``required_capability``, or
            ``log_hmac_key`` is invalid, or a supplied ``circuit_breaker``
            conflicts with ``policy``.
        AuditError: May propagate from the wrapped function call when an
            opt-in ``audit_logger`` fails to persist an audit or alert record.
        AuditIntegrityError: May propagate from the wrapped function call if
            the opt-in ``audit_logger`` is halted after a prior write failure.
            Application callers should catch these exceptions explicitly to
            avoid leaking internal errors or returning unintended 500 responses.
    """
    if not isinstance(policy, SecurityPolicy):
        raise TypeError(
            "secure_action requires a SecurityPolicy instance, "
            f"got {type(policy).__name__}."
        )
    bound_action = validate_identifier(expected_action, field_name="expected_action")
    bound_capability = (
        validate_identifier(required_capability, field_name="required_capability")
        if required_capability is not None
        else None
    )
    audit_hmac_key = _resolve_log_hmac_key(log_hmac_key)

    if circuit_breaker is None:
        breaker = CircuitBreaker(
            failure_threshold=policy.failure_threshold,
            cooldown_seconds=policy.cooldown_seconds,
        )
    elif isinstance(circuit_breaker, CircuitBreaker):
        if (
            circuit_breaker.failure_threshold != policy.failure_threshold
            or circuit_breaker.cooldown_seconds != policy.cooldown_seconds
        ):
            raise ValueError(
                "Provided circuit_breaker configuration must match policy "
                "failure_threshold and cooldown_seconds."
            )
        breaker = circuit_breaker
    else:
        raise TypeError(
            "circuit_breaker must be a CircuitBreaker instance or None, "
            f"got {type(circuit_breaker).__name__}."
        )

    if unauth_rate_limiter is None:
        unauth_limiter = UnauthenticatedRateLimiter()
    elif isinstance(unauth_rate_limiter, UnauthenticatedRateLimiter):
        unauth_limiter = unauth_rate_limiter
    else:
        raise TypeError(
            "unauth_rate_limiter must be an UnauthenticatedRateLimiter instance "
            f"or None, got {type(unauth_rate_limiter).__name__}."
        )

    if audit_logger is not None:
        from .audit import SecurityAuditLogger as _SecurityAuditLogger

        if not isinstance(audit_logger, _SecurityAuditLogger):
            raise TypeError(
                "audit_logger must be a SecurityAuditLogger instance or None, "
                f"got {type(audit_logger).__name__}."
            )

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if not callable(func):
            raise TypeError(
                f"secure_action can only decorate callables, got {type(func).__name__}."
            )
        if inspect.iscoroutinefunction(func):
            raise TypeError(
                "secure_action does not support async coroutine functions."
            )

        operation_name = getattr(func, "__qualname__", type(func).__name__)

        def _emit_audit(
            *,
            event_type: str,
            severity: str,
            outcome: str,
            source_id: str | None,
            user_id: str | None,
            details: Mapping[str, Any],
        ) -> None:
            if audit_logger is not None:
                audit_logger.record_event(
                    event_type=event_type,
                    severity=severity,
                    outcome=outcome,
                    source_id=source_id,
                    user_id=user_id,
                    details=details,
                )

        def _handle_unauth_failure(
            *,
            reason: str,
            message: str,
            identity: VerifiedIdentity | None,
        ) -> dict[str, Any]:
            network_id = identity.network_id if identity is not None else None
            network_unavailable = network_id is None
            limit_result = unauth_limiter.record_attempt(network_id)
            if not limit_result.allowed:
                retry_after = _retry_after_seconds(limit_result.retry_after)
                if limit_result.should_log:
                    _log_event(
                        logging.WARNING,
                        "failure",
                        hmac_key=audit_hmac_key,
                        operation=operation_name,
                        expected_action=bound_action,
                        network_id=network_id,
                        network_unavailable=network_unavailable,
                        reason=(
                            "unauthenticated_rate_limited_unknown_network"
                            if network_unavailable
                            else "unauthenticated_rate_limited"
                        ),
                        retry_after=retry_after,
                        suppressed_attempts=limit_result.suppressed_count,
                    )
                    _emit_audit(
                        event_type="rate_limit_blocked",
                        severity="WARNING",
                        outcome="failure",
                        source_id=network_id,
                        user_id=identity.client_id if identity is not None else None,
                        details={
                            "operation": operation_name,
                            "expected_action": bound_action,
                            "reason": (
                                "unauthenticated_rate_limited_unknown_network"
                                if network_unavailable
                                else "unauthenticated_rate_limited"
                            ),
                            "retry_after": retry_after,
                            "suppressed_attempts": limit_result.suppressed_count,
                        },
                    )
                return _build_denial(
                    status_code=429,
                    error="too_many_requests",
                    message="Too many unauthenticated attempts. Try again later.",
                    retry_after=retry_after,
                )

            _log_event(
                logging.WARNING,
                "failure",
                hmac_key=audit_hmac_key,
                operation=operation_name,
                expected_action=bound_action,
                client_id=identity.client_id if identity is not None else None,
                network_id=network_id,
                network_unavailable=network_unavailable,
                reason=reason,
            )
            _emit_audit(
                event_type="auth_session_failure",
                severity="WARNING",
                outcome="failure",
                source_id=network_id,
                user_id=identity.client_id if identity is not None else None,
                details={
                    "operation": operation_name,
                    "expected_action": bound_action,
                    "reason": reason,
                },
            )
            return _build_denial(
                status_code=401,
                error=reason,
                message=message,
            )

        @wraps(func)
        def wrapper(
            request: Mapping[str, Any],
            *args: Any,
            identity: VerifiedIdentity | None = None,
            **kwargs: Any,
        ) -> Any:
            # 1. Validate and immutably snapshot untrusted request data.
            if not isinstance(request, Mapping):
                _log_event(
                    logging.WARNING,
                    "failure",
                    hmac_key=audit_hmac_key,
                    operation=operation_name,
                    expected_action=bound_action,
                    reason="invalid_request_type",
                )
                _emit_audit(
                    event_type="request_validation_failure",
                    severity="WARNING",
                    outcome="failure",
                    source_id=identity.network_id if isinstance(identity, VerifiedIdentity) else None,
                    user_id=identity.client_id if isinstance(identity, VerifiedIdentity) else None,
                    details={
                        "operation": operation_name,
                        "expected_action": bound_action,
                        "reason": "invalid_request_type",
                    },
                )
                return _build_denial(
                    status_code=400,
                    error="invalid_request",
                    message="Request must be a mapping.",
                )

            try:
                frozen_request = _freeze_value(request)
            except (TypeError, ValueError):
                _log_event(
                    logging.WARNING,
                    "failure",
                    hmac_key=audit_hmac_key,
                    operation=operation_name,
                    expected_action=bound_action,
                    reason="invalid_request_payload",
                )
                _emit_audit(
                    event_type="request_validation_failure",
                    severity="WARNING",
                    outcome="failure",
                    source_id=identity.network_id if isinstance(identity, VerifiedIdentity) else None,
                    user_id=identity.client_id if isinstance(identity, VerifiedIdentity) else None,
                    details={
                        "operation": operation_name,
                        "expected_action": bound_action,
                        "reason": "invalid_request_payload",
                    },
                )
                return _build_denial(
                    status_code=400,
                    error="invalid_request",
                    message="Request payload contains unsupported or overly nested data.",
                )

            # 2. Verify server-side identity (never read auth/role/client_id from request).
            if not isinstance(identity, VerifiedIdentity):
                return _handle_unauth_failure(
                    reason="unauthenticated",
                    message="Authentication required.",
                    identity=None,
                )

            if identity.authenticated is not True or identity.client_id is None:
                return _handle_unauth_failure(
                    reason="unauthenticated",
                    message="Authentication required.",
                    identity=identity,
                )

            # 3. Verify active session status.
            if identity.session_active is not True:
                return _handle_unauth_failure(
                    reason="inactive_session",
                    message="An active session is required.",
                    identity=identity,
                )

            client_id = identity.client_id

            # 4. Atomic circuit breaker check (includes HALF_OPEN single-probe claim).
            check_result = breaker.acquire_permission(client_id)
            if not check_result.allowed:
                retry_after = _retry_after_seconds(check_result.retry_after)
                if check_result.should_log:
                    _log_event(
                        logging.WARNING,
                        "failure",
                        hmac_key=audit_hmac_key,
                        operation=operation_name,
                        expected_action=bound_action,
                        client_id=client_id,
                        reason=(
                            "circuit_probe_in_progress"
                            if check_result.state.value == "half_open"
                            else "circuit_open"
                        ),
                        retry_after=retry_after,
                        suppressed_attempts=check_result.suppressed_count,
                    )
                    _emit_audit(
                        event_type="rate_limit_blocked",
                        severity="WARNING",
                        outcome="failure",
                        source_id=identity.network_id,
                        user_id=client_id,
                        details={
                            "operation": operation_name,
                            "expected_action": bound_action,
                            "reason": (
                                "circuit_probe_in_progress"
                                if check_result.state.value == "half_open"
                                else "circuit_open"
                            ),
                            "retry_after": retry_after,
                            "suppressed_attempts": check_result.suppressed_count,
                        },
                    )
                return _build_denial(
                    status_code=429,
                    error="circuit_open",
                    message=(
                        "Too many failed authorization attempts. "
                        "Try again after cooldown."
                    ),
                    retry_after=retry_after,
                )

            # 5. Reject action spoofing if untrusted request supplies a mismatched action.
            if "action" in frozen_request:
                requested_action = frozen_request["action"]
                if type(requested_action) is not str or requested_action != bound_action:
                    fail_result = breaker.record_failure_atomic(
                        client_id,
                        expected_epoch=check_result.epoch,
                    )
                    _log_event(
                        logging.WARNING,
                        "failure",
                        hmac_key=audit_hmac_key,
                        operation=operation_name,
                        expected_action=bound_action,
                        client_id=client_id,
                        reason=(
                            "action_mismatch_circuit_opened"
                            if fail_result.just_opened
                            else "action_mismatch"
                        ),
                        failures=fail_result.failures,
                    )
                    _emit_audit(
                        event_type="authz_denied",
                        severity="WARNING",
                        outcome="failure",
                        source_id=identity.network_id,
                        user_id=client_id,
                        details={
                            "operation": operation_name,
                            "expected_action": bound_action,
                            "reason": "action_mismatch",
                            "failures": fail_result.failures,
                        },
                    )
                    return _build_forbidden()

            # 6. Check whether bound action is configured in policy (deny by default).
            if not policy.is_protected_action(bound_action):
                fail_result = breaker.record_failure_atomic(
                    client_id,
                    expected_epoch=check_result.epoch,
                )
                _log_event(
                    logging.WARNING,
                    "failure",
                    hmac_key=audit_hmac_key,
                    operation=operation_name,
                    expected_action=bound_action,
                    client_id=client_id,
                    reason=(
                        "unknown_or_unconfigured_action_circuit_opened"
                        if fail_result.just_opened
                        else "unknown_or_unconfigured_action"
                    ),
                    failures=fail_result.failures,
                )
                _emit_audit(
                    event_type="authz_denied",
                    severity="WARNING",
                    outcome="failure",
                    source_id=identity.network_id,
                    user_id=client_id,
                    details={
                        "operation": operation_name,
                        "expected_action": bound_action,
                        "reason": "unknown_or_unconfigured_action",
                        "failures": fail_result.failures,
                    },
                )
                return _build_forbidden()

            # 7. Enforce required role (RBAC) strictly from verified identity.
            if identity.role is None or not policy.has_required_role(identity.role):
                fail_result = breaker.record_failure_atomic(
                    client_id,
                    expected_epoch=check_result.epoch,
                )
                _log_event(
                    logging.WARNING,
                    "failure",
                    hmac_key=audit_hmac_key,
                    operation=operation_name,
                    expected_action=bound_action,
                    client_id=client_id,
                    reason=(
                        "insufficient_role_circuit_opened"
                        if fail_result.just_opened
                        else "insufficient_role"
                    ),
                    failures=fail_result.failures,
                )
                _emit_audit(
                    event_type="authz_denied",
                    severity="WARNING",
                    outcome="failure",
                    source_id=identity.network_id,
                    user_id=client_id,
                    details={
                        "operation": operation_name,
                        "expected_action": bound_action,
                        "reason": "insufficient_role",
                        "failures": fail_result.failures,
                    },
                )
                return _build_forbidden()

            # 8. Enforce explicit capability/scope (least privilege, server-verified only).
            if bound_capability is not None and bound_capability not in identity.capabilities:
                fail_result = breaker.record_failure_atomic(
                    client_id,
                    expected_epoch=check_result.epoch,
                )
                _log_event(
                    logging.WARNING,
                    "failure",
                    hmac_key=audit_hmac_key,
                    operation=operation_name,
                    expected_action=bound_action,
                    client_id=client_id,
                    role=identity.role,
                    reason=(
                        "insufficient_capability_circuit_opened"
                        if fail_result.just_opened
                        else "insufficient_capability"
                    ),
                    failures=fail_result.failures,
                )
                _emit_audit(
                    event_type="authz_denied",
                    severity="WARNING",
                    outcome="failure",
                    source_id=identity.network_id,
                    user_id=client_id,
                    details={
                        "operation": operation_name,
                        "expected_action": bound_action,
                        "role": identity.role,
                        "reason": "insufficient_capability",
                        "failures": fail_result.failures,
                    },
                )
                return _build_forbidden()

            # 9. Reset failure tracking atomically (guarded against epoch/OPEN races).
            breaker.record_success_atomic(
                client_id,
                expected_epoch=check_result.epoch,
            )
            _log_event(
                logging.INFO,
                "success",
                hmac_key=audit_hmac_key,
                operation=operation_name,
                expected_action=bound_action,
                client_id=client_id,
                role=identity.role,
                reason="half_open_probe_authorized" if check_result.is_probe else "authorized",
            )
            _emit_audit(
                event_type="authz_success",
                severity="INFO",
                outcome="success",
                source_id=identity.network_id,
                user_id=client_id,
                details={
                    "operation": operation_name,
                    "expected_action": bound_action,
                    "role": identity.role,
                    "reason": "half_open_probe_authorized" if check_result.is_probe else "authorized",
                },
            )
            return func(frozen_request, *args, **kwargs)

        # Expose only immutable policy metadata; never leak the mutable breaker.
        wrapper.policy = policy  # type: ignore[attr-defined]
        wrapper.expected_action = bound_action  # type: ignore[attr-defined]
        wrapper.required_capability = bound_capability  # type: ignore[attr-defined]
        return wrapper

    return decorator
