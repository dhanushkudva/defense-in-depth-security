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
    "DuplicateUserError",
    "FailureRecordResult",
    "PasswordPolicyError",
    "PayloadSigner",
    "RateLimitResult",
    "SIGNER_KEY_ENV_VAR",
    "SecurityPolicy",
    "SignerError",
    "SignerKeyError",
    "SignerSerializationError",
    "UnauthenticatedRateLimiter",
    "VAULT_KEY_ENV_VAR",
    "VaultDecryptionError",
    "VaultError",
    "VaultKeyError",
    "VaultSerializationError",
    "VerifiedIdentity",
    "hash_password",
    "secure_action",
    "verify_password",
]
