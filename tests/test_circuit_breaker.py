"""Tests for CircuitBreaker and UnauthenticatedRateLimiter."""

from __future__ import annotations

import math
import threading
from unittest.mock import patch

import pytest

from security.circuit_breaker import (
    CircuitBreaker,
    CircuitState,
    UnauthenticatedRateLimiter,
)


class FakeMonotonicClock:
    """Deterministic monotonic clock for fast cooldown tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


def test_invalid_constructor_arguments() -> None:
    """CircuitBreaker validates threshold, cooldown (incl. NaN/Inf/huge int), and max_clients."""
    with pytest.raises(ValueError):
        CircuitBreaker(failure_threshold=0, cooldown_seconds=30.0)
    with pytest.raises(TypeError):
        CircuitBreaker(failure_threshold=True, cooldown_seconds=30.0)
    with pytest.raises(TypeError):
        CircuitBreaker(failure_threshold=3.0, cooldown_seconds=30.0)  # type: ignore[arg-type]

    for bad_cooldown in (0.0, -1.0, math.nan, math.inf, -math.inf, 10**400):
        with pytest.raises(ValueError):
            CircuitBreaker(failure_threshold=3, cooldown_seconds=bad_cooldown)

    with pytest.raises(TypeError):
        CircuitBreaker(failure_threshold=3, cooldown_seconds=False)
    with pytest.raises(ValueError):
        CircuitBreaker(max_clients=0)
    with pytest.raises(TypeError):
        CircuitBreaker(max_clients=True)


def test_configuration_properties_are_read_only() -> None:
    """CircuitBreaker configuration cannot be mutated after construction."""
    breaker = CircuitBreaker(failure_threshold=3, cooldown_seconds=30.0, max_clients=50)

    with pytest.raises(AttributeError):
        breaker.failure_threshold = 999  # type: ignore[misc]
    with pytest.raises(AttributeError):
        breaker.cooldown_seconds = 1.0  # type: ignore[misc]
    with pytest.raises(AttributeError):
        breaker.max_clients = 9999  # type: ignore[misc]


@pytest.mark.parametrize("bad_id", ["", "   ", "user-1 ", " user-1", "user\n1", "user|x"])
def test_invalid_client_id_rejected(bad_id: str) -> None:
    """Blank, whitespace-padded, or control-char client IDs are strictly rejected."""
    breaker = CircuitBreaker()
    with pytest.raises(ValueError):
        breaker.is_open(bad_id)
    with pytest.raises(ValueError):
        breaker.record_failure(bad_id)
    with pytest.raises(ValueError):
        breaker.record_success(bad_id)

    with pytest.raises(TypeError):
        breaker.record_success(None)  # type: ignore[arg-type]


def test_opens_after_three_failures_and_preserves_opened_at() -> None:
    """Circuit opens on 3rd failure; repeated failures do not extend cooldown."""
    clock = FakeMonotonicClock()
    breaker = CircuitBreaker(failure_threshold=3, cooldown_seconds=30.0)

    with patch("security.circuit_breaker.time.monotonic", clock):
        r1 = breaker.record_failure_atomic("client-a")
        assert r1.state is CircuitState.CLOSED
        assert r1.just_opened is False
        assert r1.failures == 1

        r2 = breaker.record_failure_atomic("client-a")
        assert r2.state is CircuitState.CLOSED
        assert r2.failures == 2

        r3 = breaker.record_failure_atomic("client-a")
        assert r3.state is CircuitState.OPEN
        assert r3.just_opened is True
        assert r3.failures == 3
        assert breaker.is_open("client-a") is True
        assert breaker.remaining_cooldown("client-a") == pytest.approx(30.0)

        clock.advance(10.0)
        r4 = breaker.record_failure_atomic("client-a")
        assert r4.state is CircuitState.OPEN
        assert r4.just_opened is False
        assert breaker.remaining_cooldown("client-a") == pytest.approx(20.0)


def test_half_open_single_probe_success_and_failure() -> None:
    """Expired OPEN circuit enters HALF_OPEN and permits strictly one probe."""
    clock = FakeMonotonicClock()
    breaker = CircuitBreaker(failure_threshold=3, cooldown_seconds=30.0)

    with patch("security.circuit_breaker.time.monotonic", clock):
        for _ in range(3):
            breaker.record_failure("client-a")

        clock.advance(30.0)
        assert breaker.get_state("client-a") is CircuitState.HALF_OPEN

        # First caller claims the single probe.
        probe = breaker.acquire_permission("client-a")
        assert probe.allowed is True
        assert probe.is_probe is True
        assert probe.state is CircuitState.HALF_OPEN

        # Second concurrent caller is blocked while probe is in flight.
        second = breaker.acquire_permission("client-a")
        assert second.allowed is False
        assert second.state is CircuitState.HALF_OPEN

        # Probe failure immediately re-opens for a fresh cooldown.
        fail = breaker.record_failure_atomic("client-a", expected_epoch=probe.epoch)
        assert fail.state is CircuitState.OPEN
        assert fail.just_opened is True
        assert breaker.remaining_cooldown("client-a") == pytest.approx(30.0)

        # Advance cooldown again and let probe succeed.
        clock.advance(30.0)
        probe2 = breaker.acquire_permission("client-a")
        assert probe2.allowed is True
        assert probe2.is_probe is True

        assert breaker.record_success_atomic("client-a", expected_epoch=probe2.epoch) is True
        assert breaker.get_state("client-a") is CircuitState.CLOSED
        assert breaker.get_failure_count("client-a") == 0


def test_concurrent_success_cannot_clear_newly_opened_circuit() -> None:
    """A stale success from an earlier epoch cannot wipe an active OPEN circuit."""
    clock = FakeMonotonicClock()
    breaker = CircuitBreaker(failure_threshold=2, cooldown_seconds=30.0)

    with patch("security.circuit_breaker.time.monotonic", clock):
        # Request A passed check before circuit opened.
        req_a = breaker.acquire_permission("shared")
        assert req_a.allowed is True

        # Request B trips the circuit in the meantime.
        breaker.record_failure_atomic("shared")
        breaker.record_failure_atomic("shared")
        assert breaker.is_open("shared") is True

        # Request A's delayed success must NOT clear the open circuit.
        assert breaker.record_success_atomic("shared", expected_epoch=req_a.epoch) is False
        breaker.record_success("shared")
        assert breaker.is_open("shared") is True


def test_bounded_client_tracking_and_expired_cleanup() -> None:
    """Expired entries are pruned and total tracked entries stay bounded."""
    clock = FakeMonotonicClock()
    breaker = CircuitBreaker(failure_threshold=2, cooldown_seconds=10.0, max_clients=3)

    with patch("security.circuit_breaker.time.monotonic", clock):
        breaker.record_failure("closed-old")
        breaker.record_failure("open-1")
        breaker.record_failure("open-1")
        breaker.record_failure("open-2")
        breaker.record_failure("open-2")
        assert breaker.tracked_client_count() == 3

        # Inserting a 4th client prefers evicting the non-OPEN entry first.
        breaker.record_failure("new-client")
        assert breaker.tracked_client_count() == 3
        assert breaker.is_open("open-1") is True
        assert breaker.is_open("open-2") is True
        assert breaker.get_failure_count("closed-old") == 0

        # Advance past cooldown so idle closed entry expires and is pruned.
        clock.advance(10.0)
        breaker.record_failure("fresh-client")
        assert breaker.tracked_client_count() <= 3


def test_log_throttle_flag_on_repeated_open_attempts() -> None:
    """Repeated blocked probes throttle should_log to avoid log flooding."""
    clock = FakeMonotonicClock()
    breaker = CircuitBreaker(failure_threshold=1, cooldown_seconds=30.0)

    with patch("security.circuit_breaker.time.monotonic", clock):
        breaker.record_failure("noisy")
        logged = [
            breaker.acquire_permission("noisy").should_log for _ in range(25)
        ]
        # Only attempts 1, 10, and 20 should emit a log line.
        assert logged.count(True) == 3
        assert logged[0] is True
        assert logged[9] is True
        assert logged[19] is True


def test_independent_failure_tracking_and_manual_reset() -> None:
    """Clients are isolated and reset clears one or all entries."""
    breaker = CircuitBreaker(failure_threshold=2, cooldown_seconds=30.0)
    breaker.record_failure("c1")
    breaker.record_failure("c1")
    breaker.record_failure("c2")
    breaker.record_failure("c2")

    assert breaker.is_open("c1") is True
    breaker.reset("c1")
    assert breaker.is_open("c1") is False
    assert breaker.is_open("c2") is True

    breaker.reset()
    assert breaker.is_open("c2") is False


def test_concurrent_access_thread_safety() -> None:
    """Concurrent failures across threads reliably open with no lost updates."""
    breaker = CircuitBreaker(failure_threshold=50, cooldown_seconds=30.0)
    num_threads = 10
    failures_per_thread = 5
    barrier = threading.Barrier(num_threads)
    errors: list[Exception] = []

    def worker() -> None:
        try:
            barrier.wait()
            for _ in range(failures_per_thread):
                breaker.record_failure("shared-client")
        except Exception as exc:  # pragma: no cover - captured for assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(num_threads)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5.0)
        assert not thread.is_alive()

    assert not errors
    assert breaker.get_failure_count("shared-client") == 50
    assert breaker.is_open("shared-client") is True


def test_concurrent_half_open_allows_only_one_probe() -> None:
    """Under concurrency after cooldown, exactly one thread wins the HALF_OPEN probe."""
    clock = FakeMonotonicClock()
    breaker = CircuitBreaker(failure_threshold=1, cooldown_seconds=10.0)
    barrier = threading.Barrier(12)
    results: list[bool] = []
    results_lock = threading.Lock()

    with patch("security.circuit_breaker.time.monotonic", clock):
        breaker.record_failure("contended")
        clock.advance(10.0)

        def contender() -> None:
            barrier.wait()
            allowed = breaker.acquire_permission("contended").allowed
            with results_lock:
                results.append(allowed)

        threads = [threading.Thread(target=contender) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5.0)
            assert not thread.is_alive()

    assert results.count(True) == 1
    assert results.count(False) == 11


def test_unauthenticated_rate_limiter_window_and_bounds() -> None:
    """UnauthenticatedRateLimiter enforces window limit, recovery, and LRU bound."""
    clock = FakeMonotonicClock()
    limiter = UnauthenticatedRateLimiter(
        max_attempts=2,
        window_seconds=20.0,
        max_clients=2,
    )

    with patch("security.circuit_breaker.time.monotonic", clock):
        assert limiter.record_attempt("203.0.113.1").allowed is True
        assert limiter.record_attempt("203.0.113.1").allowed is True
        blocked = limiter.record_attempt("203.0.113.1")
        assert blocked.allowed is False
        assert blocked.retry_after == pytest.approx(20.0)

        # Separate network identity unaffected.
        assert limiter.record_attempt("203.0.113.2").allowed is True

        # LRU bound holds when 3rd network arrives.
        assert limiter.record_attempt("203.0.113.3").allowed is True
        assert limiter.tracked_network_count() == 2

        # Window expires and resets cleanly.
        clock.advance(20.0)
        assert limiter.record_attempt("203.0.113.3").allowed is True


def test_unauthenticated_rate_limiter_unknown_network_fails_safely() -> None:
    """Missing network_id uses a dedicated bucket without evicting known networks."""
    clock = FakeMonotonicClock()
    limiter = UnauthenticatedRateLimiter(
        max_attempts=5,
        window_seconds=20.0,
        max_clients=2,
        unknown_max_attempts=2,
    )

    with patch("security.circuit_breaker.time.monotonic", clock):
        assert limiter.unknown_max_attempts == 2
        with pytest.raises(AttributeError):
            limiter.unknown_max_attempts = 99  # type: ignore[misc]

        # Fill known network LRU capacity.
        assert limiter.record_attempt("203.0.113.10").allowed is True
        assert limiter.record_attempt("203.0.113.20").allowed is True
        assert limiter.tracked_network_count() == 2

        # Unknown network requests are throttled by their own conservative limit.
        assert limiter.record_attempt(None).allowed is True
        assert limiter.record_unknown_network_attempt().allowed is True
        blocked = limiter.record_attempt(None)
        assert blocked.allowed is False
        assert blocked.retry_after == pytest.approx(20.0)

        # Unknown-network flood did not consume or evict known network slots.
        assert limiter.tracked_network_count() == 2

        # Window expiry clears the unknown-network bucket cleanly.
        clock.advance(20.0)
        assert limiter.record_attempt(None).allowed is True
