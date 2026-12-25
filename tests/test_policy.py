"""Tests for SecurityPolicy validation, exact typing, bounds, and immutability."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import math

import pytest

from security.policy import (
    MAX_COOLDOWN_SECONDS,
    MAX_FAILURE_THRESHOLD,
    SecurityPolicy,
    validate_client_id,
)


class _MutableFrozenSetSubclass(frozenset):  # type: ignore[type-arg]
    """Sneaky subclass used to verify exact-type rejection."""


class _SneakyStrSubclass(str):
    """Subclass used to verify exact str rejection."""


class _SneakyIntSubclass(int):
    """Subclass used to verify exact int rejection."""


class _SneakyFloatSubclass(float):
    """Subclass used to verify exact float rejection."""


def test_valid_policy_creation() -> None:
    """A policy with valid immutable fields initializes and normalizes cooldown."""
    policy = SecurityPolicy(
        required_roles=frozenset({"admin", "sec-ops:1"}),
        protected_actions=frozenset({"delete_user", "rotate.keys"}),
        failure_threshold=3,
        cooldown_seconds=30,
    )

    assert policy.required_roles == frozenset({"admin", "sec-ops:1"})
    assert policy.protected_actions == frozenset({"delete_user", "rotate.keys"})
    assert policy.failure_threshold == 3
    assert policy.cooldown_seconds == 30.0
    assert type(policy.cooldown_seconds) is float
    assert policy.is_protected_action("delete_user") is True
    assert policy.is_protected_action("read_public") is False
    assert policy.has_required_role("admin") is True
    assert policy.has_required_role("viewer") is False


def test_default_threshold_and_cooldown() -> None:
    """Default failure threshold is 3 and default cooldown is 30.0 seconds."""
    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
    )

    assert policy.failure_threshold == 3
    assert policy.cooldown_seconds == 30.0


@pytest.mark.parametrize(
    "bad_roles",
    [
        {"admin"},
        ["admin"],
        ("admin",),
        "admin",
        {"admin": True},
        _MutableFrozenSetSubclass({"admin"}),
        None,
    ],
)
def test_rejects_mutable_subclass_or_wrong_type_roles(bad_roles: object) -> None:
    """required_roles must strictly be an exact frozenset."""
    with pytest.raises(TypeError):
        SecurityPolicy(
            required_roles=bad_roles,  # type: ignore[arg-type]
            protected_actions=frozenset({"delete_user"}),
        )


@pytest.mark.parametrize(
    "bad_actions",
    [
        {"delete_user"},
        ["delete_user"],
        ("delete_user",),
        "delete_user",
        {"delete_user": "admin"},
        _MutableFrozenSetSubclass({"delete_user"}),
        None,
    ],
)
def test_rejects_mutable_subclass_or_wrong_type_actions(bad_actions: object) -> None:
    """protected_actions must strictly be an exact frozenset."""
    with pytest.raises(TypeError):
        SecurityPolicy(
            required_roles=frozenset({"admin"}),
            protected_actions=bad_actions,  # type: ignore[arg-type]
        )


def test_rejects_empty_sets() -> None:
    """Empty role or action sets are rejected."""
    with pytest.raises(ValueError, match="required_roles"):
        SecurityPolicy(
            required_roles=frozenset(),
            protected_actions=frozenset({"delete_user"}),
        )

    with pytest.raises(ValueError, match="protected_actions"):
        SecurityPolicy(
            required_roles=frozenset({"admin"}),
            protected_actions=frozenset(),
        )


@pytest.mark.parametrize(
    "bad_entry",
    [
        "",
        "   ",
        " admin",
        "admin ",
        "admin\n",
        "admin|role",
        "аdmin",  # Cyrillic homoglyph 'а'
        "a" * 65,  # exceeds max identifier length
    ],
)
def test_rejects_invalid_identifier_entries(bad_entry: str) -> None:
    """Blank, padded, control-char, homoglyph, or oversized names are invalid."""
    with pytest.raises(ValueError):
        SecurityPolicy(
            required_roles=frozenset({bad_entry}),
            protected_actions=frozenset({"delete_user"}),
        )

    with pytest.raises(ValueError):
        SecurityPolicy(
            required_roles=frozenset({"admin"}),
            protected_actions=frozenset({bad_entry}),
        )


def test_rejects_non_string_and_subclass_entries() -> None:
    """Non-string and str-subclass members inside frozensets raise TypeError."""
    with pytest.raises(TypeError):
        SecurityPolicy(
            required_roles=frozenset({123}),  # type: ignore[arg-type]
            protected_actions=frozenset({"delete_user"}),
        )

    with pytest.raises(TypeError):
        SecurityPolicy(
            required_roles=frozenset({_SneakyStrSubclass("admin")}),
            protected_actions=frozenset({"delete_user"}),
        )

    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
    )
    assert policy.has_required_role(_SneakyStrSubclass("admin")) is False
    assert policy.is_protected_action(_SneakyStrSubclass("delete_user")) is False


@pytest.mark.parametrize(
    "bad_threshold",
    [0, -1, -100, MAX_FAILURE_THRESHOLD + 1],
)
def test_rejects_out_of_bounds_failure_threshold(bad_threshold: int) -> None:
    """failure_threshold must be within [1, MAX_FAILURE_THRESHOLD]."""
    with pytest.raises(ValueError, match="failure_threshold"):
        SecurityPolicy(
            required_roles=frozenset({"admin"}),
            protected_actions=frozenset({"delete_user"}),
            failure_threshold=bad_threshold,
        )


@pytest.mark.parametrize(
    "bad_threshold",
    [True, False, 3.0, "3", _SneakyIntSubclass(3), None],
)
def test_rejects_wrong_type_or_subclass_failure_threshold(bad_threshold: object) -> None:
    """failure_threshold must be an exact int (no bool or subclass)."""
    with pytest.raises(TypeError, match="failure_threshold"):
        SecurityPolicy(
            required_roles=frozenset({"admin"}),
            protected_actions=frozenset({"delete_user"}),
            failure_threshold=bad_threshold,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "bad_cooldown",
    [
        0,
        -5,
        -0.1,
        math.nan,
        math.inf,
        -math.inf,
        MAX_COOLDOWN_SECONDS + 1,
        10**400,  # would raise OverflowError on float() if unhandled
    ],
)
def test_rejects_invalid_cooldown_values(bad_cooldown: float) -> None:
    """cooldown_seconds must be finite, positive, bounded, and not overflow."""
    with pytest.raises(ValueError, match="cooldown_seconds"):
        SecurityPolicy(
            required_roles=frozenset({"admin"}),
            protected_actions=frozenset({"delete_user"}),
            cooldown_seconds=bad_cooldown,
        )


@pytest.mark.parametrize(
    "bad_cooldown",
    [
        True,
        False,
        "30",
        _SneakyIntSubclass(30),
        _SneakyFloatSubclass(30.0),
        None,
    ],
)
def test_rejects_wrong_type_or_subclass_cooldown(bad_cooldown: object) -> None:
    """cooldown_seconds must be an exact int or float (no bool or subclass)."""
    with pytest.raises(TypeError, match="cooldown_seconds"):
        SecurityPolicy(
            required_roles=frozenset({"admin"}),
            protected_actions=frozenset({"delete_user"}),
            cooldown_seconds=bad_cooldown,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "bad_client_id",
    ["", " ", "user-1 ", " user-1", "user\t1", "user\n1", "user|1", "u" * 129],
)
def test_validate_client_id_rejects_whitespace_and_injection(bad_client_id: str) -> None:
    """client_id strictly rejects whitespace, control chars, pipes, and long strings."""
    with pytest.raises(ValueError):
        validate_client_id(bad_client_id)


def test_frozen_policy_prevents_mutation_and_deletion() -> None:
    """Modifying or deleting fields on a frozen SecurityPolicy must fail."""
    policy = SecurityPolicy(
        required_roles=frozenset({"admin"}),
        protected_actions=frozenset({"delete_user"}),
        failure_threshold=3,
        cooldown_seconds=30.0,
    )

    with pytest.raises(FrozenInstanceError):
        policy.required_roles = frozenset({"guest"})  # type: ignore[misc]

    with pytest.raises(FrozenInstanceError):
        policy.protected_actions = frozenset({"other"})  # type: ignore[misc]

    with pytest.raises(FrozenInstanceError):
        policy.failure_threshold = 999  # type: ignore[misc]

    with pytest.raises(FrozenInstanceError):
        policy.cooldown_seconds = 1.0  # type: ignore[misc]

    with pytest.raises(FrozenInstanceError):
        del policy.failure_threshold  # type: ignore[misc]
