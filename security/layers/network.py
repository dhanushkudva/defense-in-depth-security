"""Network Layer: pre-authentication source-based rate limiting.

Reuses ``security.circuit_breaker.UnauthenticatedRateLimiter`` to avoid
duplicating locking, monotonic windowing, or bounded LRU eviction logic.

Note:
    In-memory rate limiting protects a single Python process only. Distributed
    deployments require a shared store (e.g., Redis) or edge/WAF rate limiting.
"""

from __future__ import annotations

import json
import logging
import math
from typing import Any

from ..circuit_breaker import (
    DEFAULT_MAX_CLIENTS,
    RateLimitResult,
    UnauthenticatedRateLimiter,
)
from ..decorator import _hmac_identifier, _resolve_log_hmac_key

logger = logging.getLogger("security.layers.network")

DEFAULT_MAX_REQUESTS = 5
DEFAULT_WINDOW_SECONDS = 10.0


class SourceRateLimiter:
    """Thread-safe, bounded source-based rate limiter executed before authentication.

    Defaults to **5 requests per source per 10 seconds** using ``time.monotonic()``
    (via ``UnauthenticatedRateLimiter``). Invalid source identifiers raise
    ``ValueError``/``TypeError``; ``None`` routes safely into the dedicated
    unknown-source bucket without evicting tracked known sources.
    """

    def __init__(
        self,
        *,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        max_sources: int = DEFAULT_MAX_CLIENTS,
        unknown_max_requests: int | None = None,
        log_hmac_key: bytes | None = None,
    ) -> None:
        self._limiter = UnauthenticatedRateLimiter(
            max_attempts=max_requests,
            window_seconds=window_seconds,
            max_clients=max_sources,
            unknown_max_attempts=unknown_max_requests,
        )
        self._log_hmac_key = _resolve_log_hmac_key(log_hmac_key)

    @property
    def max_requests(self) -> int:
        """Read-only maximum requests permitted per source per window."""
        return self._limiter.max_attempts

    @property
    def window_seconds(self) -> float:
        """Read-only rate-limit window duration in seconds."""
        return self._limiter.window_seconds

    @property
    def max_sources(self) -> int:
        """Read-only upper bound on tracked source identifiers."""
        return self._limiter.max_clients

    def tracked_source_count(self) -> int:
        """Return the number of currently tracked known source records."""
        return self._limiter.tracked_network_count()

    def enforce(self, source_id: str | None) -> RateLimitResult:
        """Record one incoming request from *source_id* and return the decision."""
        result = self._limiter.record_attempt(source_id)
        if not result.allowed and result.should_log:
            payload: dict[str, Any] = {
                "event": "network_rate_limit_exceeded",
                "reason": "source_rate_limited" if source_id is not None else "unknown_source_rate_limited",
                "retry_after": max(1, math.ceil(result.retry_after)),
                "suppressed_attempts": result.suppressed_count,
            }
            if source_id is not None:
                payload["source_ref"] = _hmac_identifier(source_id, self._log_hmac_key)
            else:
                payload["source_scope"] = "unavailable"
            logger.warning(json.dumps(payload, separators=(",", ":"), ensure_ascii=True))
        return result

    def check_source(self, source_id: str | None) -> dict[str, Any] | None:
        """Return a 429 denial payload if rate-limited, otherwise ``None``."""
        try:
            result = self.enforce(source_id)
        except (TypeError, ValueError):
            logger.warning(
                json.dumps(
                    {
                        "event": "network_invalid_source_id",
                        "reason": "invalid_source_identifier",
                    },
                    separators=(",", ":"),
                    ensure_ascii=True,
                )
            )
            return {
                "allowed": False,
                "status_code": 400,
                "error": "invalid_source",
                "message": "Invalid source identifier.",
            }

        if result.allowed:
            return None

        return {
            "allowed": False,
            "status_code": 429,
            "error": "rate_limit_exceeded",
            "message": "Too many requests from this source. Try again later.",
            "retry_after": max(1, math.ceil(result.retry_after)),
        }
