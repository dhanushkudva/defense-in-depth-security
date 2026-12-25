"""Defense-in-Depth Security Decorator package."""

from .circuit_breaker import (
    CircuitBreaker,
    CircuitCheckResult,
    CircuitState,
    FailureRecordResult,
    RateLimitResult,
    UnauthenticatedRateLimiter,
)
from .decorator import VerifiedIdentity, secure_action
from .policy import SecurityPolicy

__all__ = [
    "CircuitBreaker",
    "CircuitCheckResult",
    "CircuitState",
    "FailureRecordResult",
    "RateLimitResult",
    "SecurityPolicy",
    "UnauthenticatedRateLimiter",
    "VerifiedIdentity",
    "secure_action",
]
