"""Thread-safe, bounded per-client circuit breaker and unauthenticated limiter.

Supports the Availability pillar of the CIA Triad by failing fast for
clients that repeatedly fail authorization checks, using atomic state
transitions, a HALF_OPEN single-probe recovery state, monotonic time, and
bounded LRU client tracking.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum
import threading
import time

from .policy import (
    validate_client_id,
    validate_cooldown_seconds,
    validate_failure_threshold,
    validate_max_clients,
)

DEFAULT_MAX_CLIENTS = 10_000
_OPEN_LOG_THROTTLE_INTERVAL = 10


class CircuitState(Enum):
    """Lifecycle states of a single client's circuit breaker."""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True)
class CircuitCheckResult:
    """Atomic snapshot returned when checking whether a request may proceed."""

    allowed: bool
    state: CircuitState
    retry_after: float
    is_probe: bool
    epoch: int
    should_log: bool = True
    suppressed_count: int = 0


@dataclass(frozen=True)
class FailureRecordResult:
    """Atomic snapshot returned after recording an authorization failure."""

    state: CircuitState
    just_opened: bool
    failures: int
    retry_after: float


@dataclass
class _ClientCircuitState:
    """Mutable internal state tracked independently for a single client."""

    failures: int = 0
    state: CircuitState = CircuitState.CLOSED
    opened_at: float | None = None
    last_failure_at: float | None = None
    epoch: int = 0
    probe_in_flight: bool = False
    suppressed_logs: int = 0


class CircuitBreaker:
    """Thread-safe per-client circuit breaker with HALF_OPEN single-probe recovery.

    State transitions:
        - ``CLOSED`` -> ``OPEN`` after ``failure_threshold`` consecutive failures.
        - ``OPEN`` -> ``HALF_OPEN`` once ``cooldown_seconds`` elapse; exactly one
          probe request is permitted while ``HALF_OPEN``.
        - ``HALF_OPEN`` -> ``CLOSED`` if the probe succeeds.
        - ``HALF_OPEN`` -> ``OPEN`` immediately if the probe fails.

    Memory usage is bounded by ``max_clients`` with expired-entry pruning and
    LRU eviction (preferring to evict non-OPEN entries before OPEN entries).
    """

    def __init__(
        self,
        failure_threshold: int = 3,
        cooldown_seconds: float = 30.0,
        max_clients: int = DEFAULT_MAX_CLIENTS,
    ) -> None:
        self._failure_threshold = validate_failure_threshold(failure_threshold)
        self._cooldown_seconds = validate_cooldown_seconds(cooldown_seconds)
        self._max_clients = validate_max_clients(max_clients)
        self._states: OrderedDict[str, _ClientCircuitState] = OrderedDict()
        self._lock = threading.Lock()

    @property
    def failure_threshold(self) -> int:
        """Read-only consecutive failure threshold."""
        return self._failure_threshold

    @property
    def cooldown_seconds(self) -> float:
        """Read-only open-circuit cooldown duration in seconds."""
        return self._cooldown_seconds

    @property
    def max_clients(self) -> int:
        """Read-only upper bound on concurrently tracked client entries."""
        return self._max_clients

    def _is_entry_expired(self, state: _ClientCircuitState, now: float) -> bool:
        """Return True if an entry's open cooldown or closed idle window elapsed."""
        if state.state is CircuitState.OPEN and state.opened_at is not None:
            return (now - state.opened_at) >= self._cooldown_seconds
        if state.state is CircuitState.CLOSED and state.last_failure_at is not None:
            return (now - state.last_failure_at) >= self._cooldown_seconds
        return False

    def _prune_expired(self, now: float) -> None:
        """Remove expired entries while holding ``self._lock``."""
        expired_keys = [
            key
            for key, entry in self._states.items()
            if self._is_entry_expired(entry, now)
        ]
        for key in expired_keys:
            del self._states[key]

    def _evict_if_full(self, now: float) -> None:
        """Keep tracked client count strictly below ``max_clients`` before insert.

        Caller must hold ``self._lock``.
        """
        if len(self._states) < self._max_clients:
            return

        self._prune_expired(now)
        if len(self._states) < self._max_clients:
            return

        # Prefer evicting the oldest non-OPEN entry so an attacker flooding with
        # new client IDs cannot trivially evict active OPEN circuits.
        for key, entry in self._states.items():
            if entry.state is not CircuitState.OPEN:
                del self._states[key]
                return

        # Fallback: every slot is OPEN; evict the least-recently-used entry.
        self._states.popitem(last=False)

    def _get_or_update_open_expiry(
        self,
        client_id: str,
        now: float,
    ) -> _ClientCircuitState | None:
        """Fetch client state; transition expired OPEN->HALF_OPEN when appropriate.

        Note: Only used for read/query checks (``is_open``, ``remaining_cooldown``)
        and failure counting. Call ``acquire_permission`` to claim a HALF_OPEN probe.
        Caller must hold ``self._lock``.
        """
        state = self._states.get(client_id)
        if state is None:
            return None

        if state.state is CircuitState.OPEN and state.opened_at is not None:
            if (now - state.opened_at) >= self._cooldown_seconds:
                state.state = CircuitState.HALF_OPEN
                state.opened_at = None
                state.probe_in_flight = False
                state.suppressed_logs = 0
                state.epoch += 1

        self._states.move_to_end(client_id)
        return state

    def acquire_permission(self, client_id: str) -> CircuitCheckResult:
        """Atomically check circuit state and claim a single probe if HALF_OPEN."""
        validated_id = validate_client_id(client_id)
        with self._lock:
            now = time.monotonic()
            state = self._get_or_update_open_expiry(validated_id, now)

            if state is None:
                return CircuitCheckResult(
                    allowed=True,
                    state=CircuitState.CLOSED,
                    retry_after=0.0,
                    is_probe=False,
                    epoch=0,
                )

            if state.state is CircuitState.OPEN and state.opened_at is not None:
                remaining = max(0.0, self._cooldown_seconds - (now - state.opened_at))
                state.suppressed_logs += 1
                should_log = (
                    state.suppressed_logs == 1
                    or state.suppressed_logs % _OPEN_LOG_THROTTLE_INTERVAL == 0
                )
                return CircuitCheckResult(
                    allowed=False,
                    state=CircuitState.OPEN,
                    retry_after=remaining,
                    is_probe=False,
                    epoch=state.epoch,
                    should_log=should_log,
                    suppressed_count=state.suppressed_logs,
                )

            if state.state is CircuitState.HALF_OPEN:
                if state.probe_in_flight:
                    state.suppressed_logs += 1
                    should_log = (
                        state.suppressed_logs == 1
                        or state.suppressed_logs % _OPEN_LOG_THROTTLE_INTERVAL == 0
                    )
                    return CircuitCheckResult(
                        allowed=False,
                        state=CircuitState.HALF_OPEN,
                        retry_after=min(1.0, self._cooldown_seconds),
                        is_probe=False,
                        epoch=state.epoch,
                        should_log=should_log,
                        suppressed_count=state.suppressed_logs,
                    )
                state.probe_in_flight = True
                return CircuitCheckResult(
                    allowed=True,
                    state=CircuitState.HALF_OPEN,
                    retry_after=0.0,
                    is_probe=True,
                    epoch=state.epoch,
                )

            return CircuitCheckResult(
                allowed=True,
                state=CircuitState.CLOSED,
                retry_after=0.0,
                is_probe=False,
                epoch=state.epoch,
            )

    def record_failure_atomic(
        self,
        client_id: str,
        *,
        expected_epoch: int | None = None,
    ) -> FailureRecordResult:
        """Atomically record a failed authorization attempt and return state snapshot."""
        validated_id = validate_client_id(client_id)
        with self._lock:
            now = time.monotonic()
            state = self._get_or_update_open_expiry(validated_id, now)

            if state is None:
                self._evict_if_full(now)
                state = _ClientCircuitState()
                self._states[validated_id] = state

            if state.state is CircuitState.OPEN and state.opened_at is not None:
                # Preserve opened_at so repeated probes cannot extend cooldown.
                remaining = max(0.0, self._cooldown_seconds - (now - state.opened_at))
                return FailureRecordResult(
                    state=CircuitState.OPEN,
                    just_opened=False,
                    failures=state.failures,
                    retry_after=remaining,
                )

            if state.state is CircuitState.HALF_OPEN:
                if expected_epoch is not None and state.epoch != expected_epoch:
                    return FailureRecordResult(
                        state=CircuitState.HALF_OPEN,
                        just_opened=False,
                        failures=state.failures,
                        retry_after=min(1.0, self._cooldown_seconds),
                    )
                # Failed HALF_OPEN probe immediately re-opens the circuit.
                state.failures += 1
                state.last_failure_at = now
                state.state = CircuitState.OPEN
                state.opened_at = now
                state.probe_in_flight = False
                state.suppressed_logs = 0
                state.epoch += 1
                return FailureRecordResult(
                    state=CircuitState.OPEN,
                    just_opened=True,
                    failures=state.failures,
                    retry_after=self._cooldown_seconds,
                )

            state.failures += 1
            state.last_failure_at = now
            if state.failures >= self._failure_threshold:
                state.state = CircuitState.OPEN
                state.opened_at = now
                state.probe_in_flight = False
                state.suppressed_logs = 0
                state.epoch += 1
                return FailureRecordResult(
                    state=CircuitState.OPEN,
                    just_opened=True,
                    failures=state.failures,
                    retry_after=self._cooldown_seconds,
                )

            return FailureRecordResult(
                state=CircuitState.CLOSED,
                just_opened=False,
                failures=state.failures,
                retry_after=0.0,
            )

    def record_success_atomic(
        self,
        client_id: str,
        *,
        expected_epoch: int | None = None,
    ) -> bool:
        """Atomically reset failure tracking if safe against epoch/OPEN races.

        Returns True if cleared (or no state existed), False if ignored because
        the circuit is currently OPEN or the epoch no longer matches.
        """
        validated_id = validate_client_id(client_id)
        with self._lock:
            now = time.monotonic()
            state = self._get_or_update_open_expiry(validated_id, now)
            if state is None:
                return True

            if state.state is CircuitState.OPEN:
                # Never allow a stale success to clear an active OPEN circuit.
                return False

            if expected_epoch is not None and state.epoch != expected_epoch:
                return False

            del self._states[validated_id]
            return True

    def is_open(self, client_id: str) -> bool:
        """Return True if *client_id*'s circuit is currently OPEN."""
        validated_id = validate_client_id(client_id)
        with self._lock:
            state = self._get_or_update_open_expiry(validated_id, time.monotonic())
            return state is not None and state.state is CircuitState.OPEN

    def allow_request(self, client_id: str) -> bool:
        """Return True if *client_id* may attempt a request right now."""
        return self.acquire_permission(client_id).allowed

    def get_state(self, client_id: str) -> CircuitState:
        """Return the current ``CircuitState`` for *client_id*."""
        validated_id = validate_client_id(client_id)
        with self._lock:
            state = self._get_or_update_open_expiry(validated_id, time.monotonic())
            return CircuitState.CLOSED if state is None else state.state

    def remaining_cooldown(self, client_id: str) -> float:
        """Return remaining open-circuit seconds for *client_id*, or 0.0."""
        validated_id = validate_client_id(client_id)
        with self._lock:
            now = time.monotonic()
            state = self._get_or_update_open_expiry(validated_id, now)
            if state is None or state.state is not CircuitState.OPEN or state.opened_at is None:
                return 0.0
            return max(0.0, self._cooldown_seconds - (now - state.opened_at))

    def record_failure(self, client_id: str) -> bool:
        """Record a failed authorization attempt; return True if circuit is OPEN."""
        return self.record_failure_atomic(client_id).state is CircuitState.OPEN

    def record_success(self, client_id: str) -> None:
        """Reset failure tracking for *client_id* if not currently OPEN."""
        self.record_success_atomic(client_id)

    def get_failure_count(self, client_id: str) -> int:
        """Return current consecutive failure count for *client_id*."""
        validated_id = validate_client_id(client_id)
        with self._lock:
            state = self._get_or_update_open_expiry(validated_id, time.monotonic())
            return 0 if state is None else state.failures

    def tracked_client_count(self) -> int:
        """Return the number of currently tracked client entries."""
        with self._lock:
            return len(self._states)

    def reset(self, client_id: str | None = None) -> None:
        """Manually clear state for a single client or for all clients."""
        with self._lock:
            if client_id is None:
                self._states.clear()
                return
            validated_id = validate_client_id(client_id)
            self._states.pop(validated_id, None)


@dataclass
class _NetworkWindowState:
    """Internal counter state for unauthenticated request throttling."""

    attempts: int
    window_started_at: float
    suppressed_logs: int = 0


@dataclass(frozen=True)
class RateLimitResult:
    """Atomic result from checking/recording an unauthenticated attempt."""

    allowed: bool
    retry_after: float
    should_log: bool = True
    suppressed_count: int = 0


class UnauthenticatedRateLimiter:
    """Bounded, thread-safe limiter for unauthenticated requests per network ID.

    Keyed by a **trusted server-side network identity** (such as peer IP address),
    never by caller-supplied ``client_id`` fields. When trusted network identity
    is unavailable (``None``), attempts fail safely into a dedicated shared
    unknown-network bucket that cannot collide with valid network IDs and cannot
    evict known network entries from the LRU cache.
    """

    def __init__(
        self,
        max_attempts: int = 5,
        window_seconds: float = 30.0,
        max_clients: int = DEFAULT_MAX_CLIENTS,
        unknown_max_attempts: int | None = None,
    ) -> None:
        self._max_attempts = validate_failure_threshold(max_attempts)
        self._window_seconds = validate_cooldown_seconds(window_seconds)
        self._max_clients = validate_max_clients(max_clients)
        self._unknown_max_attempts = (
            self._max_attempts
            if unknown_max_attempts is None
            else validate_failure_threshold(unknown_max_attempts)
        )
        self._windows: OrderedDict[str, _NetworkWindowState] = OrderedDict()
        self._unknown_window: _NetworkWindowState | None = None
        self._lock = threading.Lock()

    @property
    def max_attempts(self) -> int:
        """Read-only maximum unauthenticated attempts allowed per window."""
        return self._max_attempts

    @property
    def unknown_max_attempts(self) -> int:
        """Read-only limit for unauthenticated attempts lacking network identity."""
        return self._unknown_max_attempts

    @property
    def window_seconds(self) -> float:
        """Read-only fixed window duration in seconds."""
        return self._window_seconds

    @property
    def max_clients(self) -> int:
        """Read-only upper bound on tracked network identities."""
        return self._max_clients

    def _prune_expired(self, now: float) -> None:
        expired = [
            key
            for key, entry in self._windows.items()
            if (now - entry.window_started_at) >= self._window_seconds
        ]
        for key in expired:
            del self._windows[key]

    def _evaluate_entry(
        self,
        entry: _NetworkWindowState,
        *,
        limit: int,
        now: float,
    ) -> RateLimitResult:
        entry.attempts += 1
        if entry.attempts > limit:
            remaining = max(
                0.0,
                self._window_seconds - (now - entry.window_started_at),
            )
            entry.suppressed_logs += 1
            should_log = (
                entry.suppressed_logs == 1
                or entry.suppressed_logs % _OPEN_LOG_THROTTLE_INTERVAL == 0
            )
            return RateLimitResult(
                allowed=False,
                retry_after=remaining,
                should_log=should_log,
                suppressed_count=entry.suppressed_logs,
            )

        return RateLimitResult(allowed=True, retry_after=0.0)

    def record_unknown_network_attempt(self) -> RateLimitResult:
        """Fail-safe limiter for unauthenticated calls with no trusted network ID."""
        with self._lock:
            now = time.monotonic()
            if (
                self._unknown_window is not None
                and (now - self._unknown_window.window_started_at) >= self._window_seconds
            ):
                self._unknown_window = None

            if self._unknown_window is None:
                self._unknown_window = _NetworkWindowState(
                    attempts=0,
                    window_started_at=now,
                )

            return self._evaluate_entry(
                self._unknown_window,
                limit=self._unknown_max_attempts,
                now=now,
            )

    def record_attempt(self, network_id: str | None) -> RateLimitResult:
        """Record an unauthenticated or inactive-session failure.

        If *network_id* is ``None``, routes safely to the dedicated
        unknown-network bucket instead of bypassing rate limiting.
        """
        if network_id is None:
            return self.record_unknown_network_attempt()

        validated_id = validate_client_id(network_id, field_name="network_id")
        with self._lock:
            now = time.monotonic()
            entry = self._windows.get(validated_id)

            if entry is not None and (now - entry.window_started_at) >= self._window_seconds:
                del self._windows[validated_id]
                entry = None

            if entry is None:
                if len(self._windows) >= self._max_clients:
                    self._prune_expired(now)
                if len(self._windows) >= self._max_clients:
                    self._windows.popitem(last=False)
                entry = _NetworkWindowState(attempts=0, window_started_at=now)
                self._windows[validated_id] = entry
            else:
                self._windows.move_to_end(validated_id)

            return self._evaluate_entry(
                entry,
                limit=self._max_attempts,
                now=now,
            )

    def tracked_network_count(self) -> int:
        """Return the number of currently tracked known network identities."""
        with self._lock:
            return len(self._windows)
