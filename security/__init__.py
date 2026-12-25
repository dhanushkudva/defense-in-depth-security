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
    "CircuitBreaker",
    "CircuitCheckResult",
    "CircuitState",
    "ConfigVault",
    "FailureRecordResult",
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
    "secure_action",
]
