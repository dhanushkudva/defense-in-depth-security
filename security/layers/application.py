"""Application Layer: composes Network rate limiting with least-privilege AuthZ.

Execution order:
    1. Network Layer (``SourceRateLimiter`` — strictly BEFORE authentication)
    2. Authentication resolution (``identity_provider()`` or verified ``identity``)
    3. Existing ``secure_action`` pipeline:
       Request Snapshot -> AuthN (401) -> Active Session (401) ->
       Circuit Breaker (429) -> Bound Action (403) -> Role RBAC (403) ->
       Explicit Capability/Scope (403) -> Protected Operation (200)
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import wraps
import inspect
from typing import Any

from ..circuit_breaker import CircuitBreaker, UnauthenticatedRateLimiter
from ..decorator import VerifiedIdentity, secure_action
from ..policy import SecurityPolicy, validate_identifier
from .network import SourceRateLimiter


def secure_layered_action(
    policy: SecurityPolicy,
    *,
    expected_action: str,
    required_capability: str,
    network_limiter: SourceRateLimiter | None = None,
    circuit_breaker: CircuitBreaker | None = None,
    unauth_rate_limiter: UnauthenticatedRateLimiter | None = None,
    log_hmac_key: bytes | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Wrap a synchronous function with Network + Application layered security.

    Requires an explicit ``required_capability`` (least privilege) and executes
    ``SourceRateLimiter`` **before** calling ``identity_provider()`` or entering
    ``secure_action`` authentication checks.
    """
    validated_capability = validate_identifier(
        required_capability,
        field_name="required_capability",
    )
    if network_limiter is None:
        active_network_limiter = SourceRateLimiter(log_hmac_key=log_hmac_key)
    elif isinstance(network_limiter, SourceRateLimiter):
        active_network_limiter = network_limiter
    else:
        raise TypeError(
            "network_limiter must be a SourceRateLimiter instance or None, "
            f"got {type(network_limiter).__name__}."
        )

    app_decorator = secure_action(
        policy,
        expected_action=expected_action,
        circuit_breaker=circuit_breaker,
        unauth_rate_limiter=unauth_rate_limiter,
        log_hmac_key=log_hmac_key,
        required_capability=validated_capability,
    )

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if not callable(func):
            raise TypeError(
                "secure_layered_action can only decorate callables, "
                f"got {type(func).__name__}."
            )
        if inspect.iscoroutinefunction(func):
            raise TypeError(
                "secure_layered_action does not support async coroutine functions."
            )

        protected_func = app_decorator(func)

        @wraps(func)
        def wrapper(
            request: Mapping[str, Any],
            *args: Any,
            source_id: str | None = None,
            identity: VerifiedIdentity | None = None,
            identity_provider: Callable[[], VerifiedIdentity] | None = None,
            **kwargs: Any,
        ) -> Any:
            # Layer 1 — Network: reject before authentication is ever invoked.
            rate_limit_denial = active_network_limiter.check_source(source_id)
            if rate_limit_denial is not None:
                return rate_limit_denial

            # Layer 2 — Authentication lookup (runs ONLY after passing Layer 1).
            resolved_identity = (
                identity_provider() if identity_provider is not None else identity
            )

            # Layer 3 — Application: AuthN (401), Session (401), Circuit (429),
            # Bound Action (403), RBAC (403), Capability (403), Protected Op (200).
            return protected_func(
                request,
                *args,
                identity=resolved_identity,
                **kwargs,
            )

        wrapper.policy = policy  # type: ignore[attr-defined]
        wrapper.expected_action = protected_func.expected_action  # type: ignore[attr-defined]
        wrapper.required_capability = validated_capability  # type: ignore[attr-defined]
        return wrapper

    return decorator
