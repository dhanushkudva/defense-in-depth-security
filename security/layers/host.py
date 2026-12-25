"""Host Layer: fail-closed boot-time environment and secret validation.

Reuses ``ConfigVault``, ``PayloadSigner``, and ``validate_log_hmac_key`` rather
than duplicating cryptographic key checks.

Important Caveat:
    Validating that environment variables exist and contain well-formed keys
    does **not** prove that secrets are securely stored at rest (e.g., in a
    hardware security module or managed KMS). It only catches misconfiguration
    at startup before serving traffic.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import logging
import os

from ..decorator import validate_log_hmac_key
from ..signer import SIGNER_KEY_ENV_VAR, PayloadSigner, SignerKeyError
from ..vault import VAULT_KEY_ENV_VAR, ConfigVault, VaultKeyError

logger = logging.getLogger("security.layers.host")

_ALLOWED_ENVIRONMENTS = frozenset({"production", "staging", "development", "test"})
_TRUE_VALUES = frozenset({"true", "1", "yes"})
_FALSE_VALUES = frozenset({"false", "0", "no"})
_LOG_HMAC_ENV_VAR = "SECURITY_LOG_HMAC_KEY"

DEFAULT_REQUIRED_ENV_VARS: frozenset[str] = frozenset(
    {
        VAULT_KEY_ENV_VAR,
        SIGNER_KEY_ENV_VAR,
        _LOG_HMAC_ENV_VAR,
    }
)


class HostConfigurationError(RuntimeError):
    """Raised when boot-time host security validation fails."""


@dataclass(frozen=True)
class HostStartupResult:
    """Immutable startup check outcome (never contains secret values)."""

    ok: bool
    exit_code: int
    environment: str
    errors: tuple[str, ...]
    vault_ready: bool


def _log_host_event(level: int, event: str, environment: str, errors: tuple[str, ...]) -> None:
    """Emit structured JSON log without printing any secret or env-var values."""
    payload = {
        "event": event,
        "environment": environment,
        "errors": list(errors),
    }
    logger.log(level, json.dumps(payload, separators=(",", ":"), ensure_ascii=True))


def _parse_debug_flag(raw_debug: str | None) -> tuple[bool | None, str | None]:
    if raw_debug is None:
        return False, None
    normalized = raw_debug.strip().lower()
    if normalized in _TRUE_VALUES:
        return True, None
    if normalized in _FALSE_VALUES:
        return False, None
    return None, "invalid_debug_flag"


def validate_host_environment(
    environ: Mapping[str, str] | None = None,
    *,
    required_env_vars: frozenset[str] = DEFAULT_REQUIRED_ENV_VARS,
) -> HostStartupResult:
    """Validate host runtime configuration fail-closed without exposing secrets.

    Checks:
        1. ``APP_ENV`` is explicitly set to an allowed environment name.
        2. ``DEBUG`` is a valid boolean value and is **never** ``True`` in production.
        3. All ``required_env_vars`` are present and non-empty.
        4. Vault, signer, and log HMAC keys validate through the existing
           ``ConfigVault``, ``PayloadSigner``, and ``validate_log_hmac_key`` modules.
    """
    env = os.environ if environ is None else environ
    errors: list[str] = []
    vault_ready = False

    raw_env = env.get("APP_ENV")
    if not isinstance(raw_env, str) or not raw_env.strip():
        environment = "unknown"
        errors.append("missing_app_env")
    else:
        environment = raw_env.strip().lower()
        if environment not in _ALLOWED_ENVIRONMENTS:
            errors.append("invalid_app_env")

    debug_enabled, debug_error = _parse_debug_flag(env.get("DEBUG"))
    if debug_error is not None:
        errors.append(debug_error)
    elif environment == "production" and debug_enabled is True:
        errors.append("debug_enabled_in_production")

    for var_name in sorted(required_env_vars):
        val = env.get(var_name)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"missing_env:{var_name}")

    # Validate cryptographic keys using existing security modules (no duplication).
    vault_raw = env.get(VAULT_KEY_ENV_VAR)
    if isinstance(vault_raw, str) and vault_raw.strip():
        try:
            ConfigVault(key=vault_raw.encode("ascii"))
            vault_ready = True
        except (UnicodeEncodeError, VaultKeyError):
            errors.append(f"invalid_key:{VAULT_KEY_ENV_VAR}")

    signer_raw = env.get(SIGNER_KEY_ENV_VAR)
    if isinstance(signer_raw, str) and signer_raw.strip():
        try:
            PayloadSigner(key=signer_raw.encode("utf-8"))
        except (UnicodeEncodeError, SignerKeyError):
            errors.append(f"invalid_key:{SIGNER_KEY_ENV_VAR}")

    log_hmac_raw = env.get(_LOG_HMAC_ENV_VAR)
    if isinstance(log_hmac_raw, str) and log_hmac_raw.strip():
        try:
            validate_log_hmac_key(log_hmac_raw.encode("utf-8"))
        except (UnicodeEncodeError, TypeError, ValueError):
            errors.append(f"invalid_key:{_LOG_HMAC_ENV_VAR}")

    ok = len(errors) == 0
    result = HostStartupResult(
        ok=ok,
        exit_code=0 if ok else 1,
        environment=environment,
        errors=tuple(errors),
        vault_ready=vault_ready,
    )
    _log_host_event(
        logging.INFO if ok else logging.ERROR,
        "host_validation_success" if ok else "host_validation_failure",
        environment,
        result.errors,
    )
    return result


def assert_host_ready(
    environ: Mapping[str, str] | None = None,
    *,
    required_env_vars: frozenset[str] = DEFAULT_REQUIRED_ENV_VARS,
) -> HostStartupResult:
    """Validate host environment and raise ``HostConfigurationError`` on failure."""
    result = validate_host_environment(environ, required_env_vars=required_env_vars)
    if not result.ok:
        raise HostConfigurationError(
            f"Host security validation failed (exit_code={result.exit_code}): "
            + ", ".join(result.errors)
        )
    return result
