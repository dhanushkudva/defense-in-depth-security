"""Defense-in-Depth Security Decorator package."""

from .auth import (
    AuthError,
    AuthService,
    DuplicateUserError,
    PasswordPolicyError,
    hash_password,
    verify_password,
)
from .circuit_breaker import (
    CircuitBreaker,
    CircuitCheckResult,
    CircuitState,
    FailureRecordResult,
    RateLimitResult,
    UnauthenticatedRateLimiter,
)
from .decorator import VerifiedIdentity, secure_action
from .layers import (
    DEFAULT_REQUIRED_ENV_VARS,
    HostConfigurationError,
    HostStartupResult,
    SourceRateLimiter,
    assert_host_ready,
    secure_layered_action,
    validate_host_environment,
)
from .policy import SecurityPolicy
from .signer import (
    PayloadSigner,
    SIGNER_KEY_ENV_VAR,
    SignerError,
    SignerKeyError,
    SignerSerializationError,
)
from .vault import (
    ConfigVault,
    VAULT_KEY_ENV_VAR,
    VaultDecryptionError,
    VaultError,
    VaultKeyError,
    VaultSerializationError,
)

__all__ = [
    "AuthError",
    "AuthService",
    "CircuitBreaker",
    "CircuitCheckResult",
    "CircuitState",
    "ConfigVault",
    "DEFAULT_REQUIRED_ENV_VARS",
    "DuplicateUserError",
    "FailureRecordResult",
    "HostConfigurationError",
    "HostStartupResult",
    "PasswordPolicyError",
    "PayloadSigner",
    "RateLimitResult",
    "SIGNER_KEY_ENV_VAR",
    "SecurityPolicy",
    "SignerError",
    "SignerKeyError",
    "SignerSerializationError",
    "SourceRateLimiter",
    "UnauthenticatedRateLimiter",
    "VAULT_KEY_ENV_VAR",
    "VaultDecryptionError",
    "VaultError",
    "VaultKeyError",
    "VaultSerializationError",
    "VerifiedIdentity",
    "assert_host_ready",
    "hash_password",
    "secure_action",
    "secure_layered_action",
    "validate_host_environment",
    "verify_password",
]
