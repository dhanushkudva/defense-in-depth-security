"""Immutable, runtime-validated security policy configuration.

Supports the Integrity pillar of the CIA Triad by ensuring authorization
rules cannot be silently corrupted or mutated at runtime. Also provides
shared exact-type validators reused across the security package.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import re

IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")

MAX_FAILURE_THRESHOLD = 1_000
MAX_COOLDOWN_SECONDS = 86_400.0  # 24 hours
MAX_CLIENTS = 1_000_000
MAX_POLICY_ENTRIES = 1_000


def validate_identifier(value: object, field_name: str) -> str:
    """Validate that *value* is an exact ``str`` matching strict ASCII rules."""
    if type(value) is not str:
        raise TypeError(
            f"{field_name} must be an exact str, got {type(value).__name__}."
        )
    if not IDENTIFIER_RE.fullmatch(value):
        raise ValueError(
            f"{field_name} must be 1-64 characters using only ASCII letters, "
            "digits, '_', '.', ':', or '-'."
        )
    return value


def validate_client_id(value: object, field_name: str = "client_id") -> str:
    """Validate a client or network identifier strictly (no whitespace/control chars)."""
    if type(value) is not str:
        raise TypeError(
            f"{field_name} must be an exact str, got {type(value).__name__}."
        )
    if not CLIENT_ID_RE.fullmatch(value):
        raise ValueError(
            f"{field_name} must be 1-128 characters using only ASCII letters, "
            "digits, '_', '.', ':', '@', or '-' (no whitespace or control characters)."
        )
    return value


def validate_immutable_string_set(value: object, field_name: str) -> None:
    """Validate that *value* is an exact, bounded, non-empty frozenset of identifiers."""
    if type(value) is not frozenset:
        raise TypeError(
            f"{field_name} must be an exact frozenset[str] to guarantee immutability, "
            f"got {type(value).__name__}."
        )
    if not value:
        raise ValueError(f"{field_name} must not be empty.")
    if len(value) > MAX_POLICY_ENTRIES:
        raise ValueError(
            f"{field_name} must contain at most {MAX_POLICY_ENTRIES} entries."
        )

    for item in value:
        validate_identifier(item, f"Entry in {field_name}")


def validate_failure_threshold(value: object) -> int:
    """Validate that failure_threshold is an exact int in [1, MAX_FAILURE_THRESHOLD]."""
    if type(value) is not int:
        raise TypeError(
            f"failure_threshold must be an exact int, got {type(value).__name__}."
        )
    if value < 1 or value > MAX_FAILURE_THRESHOLD:
        raise ValueError(
            f"failure_threshold must be between 1 and {MAX_FAILURE_THRESHOLD}."
        )
    return value


def validate_cooldown_seconds(value: object) -> float:
    """Validate that cooldown_seconds is a finite number in (0, MAX_COOLDOWN_SECONDS]."""
    if type(value) not in (int, float):
        raise TypeError(
            "cooldown_seconds must be an exact int or float, "
            f"got {type(value).__name__}."
        )
    try:
        numeric_value = float(value)
    except OverflowError as exc:
        raise ValueError(
            f"cooldown_seconds is too large; maximum is {MAX_COOLDOWN_SECONDS}."
        ) from exc

    if not math.isfinite(numeric_value) or numeric_value <= 0:
        raise ValueError("cooldown_seconds must be a finite number greater than 0.")
    if numeric_value > MAX_COOLDOWN_SECONDS:
        raise ValueError(
            f"cooldown_seconds must not exceed {MAX_COOLDOWN_SECONDS} seconds."
        )
    return numeric_value


def validate_max_clients(value: object) -> int:
    """Validate that max_clients is an exact int in [1, MAX_CLIENTS]."""
    if type(value) is not int:
        raise TypeError(
            f"max_clients must be an exact int, got {type(value).__name__}."
        )
    if value < 1 or value > MAX_CLIENTS:
        raise ValueError(f"max_clients must be between 1 and {MAX_CLIENTS}.")
    return value


@dataclass(frozen=True)
class SecurityPolicy:
    """Immutable configuration governing RBAC and circuit-breaker behavior.

    Note:
        Python's ``frozen=True`` dataclass blocks normal attribute assignment
        and deletion, but cannot prevent deliberate low-level bypasses such as
        ``object.__setattr__()``.
    """

    required_roles: frozenset[str]
    protected_actions: frozenset[str]
    failure_threshold: int = 3
    cooldown_seconds: float = 30.0

    def __post_init__(self) -> None:
        validate_immutable_string_set(self.required_roles, "required_roles")
        validate_immutable_string_set(self.protected_actions, "protected_actions")
        validate_failure_threshold(self.failure_threshold)
        normalized_cooldown = validate_cooldown_seconds(self.cooldown_seconds)

        if type(self.cooldown_seconds) is int:
            object.__setattr__(self, "cooldown_seconds", normalized_cooldown)

    def is_protected_action(self, action: str) -> bool:
        """Return True if *action* is an exact str configured in this policy."""
        return type(action) is str and action in self.protected_actions

    def has_required_role(self, role: str) -> bool:
        """Return True if *role* is an exact str satisfying this policy."""
        return type(role) is str and role in self.required_roles
