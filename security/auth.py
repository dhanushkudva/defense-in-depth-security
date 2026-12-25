"""Authentication and opaque server-side session management.

Demonstrates the strict boundary between:
    - Authentication (AuthN, 401): verifying credentials via ``hashlib.scrypt``
      and validating opaque CSPRNG session tokens stored only as SHA-256 hashes.
    - Authorization (AuthZ, 403): enforced separately by ``secure_action`` using
      the returned ``VerifiedIdentity``.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
from typing import Any

from .decorator import (
    VerifiedIdentity,
    _hmac_identifier,
    _resolve_log_hmac_key,
)
from .policy import (
    validate_client_id,
    validate_cooldown_seconds,
    validate_identifier,
    validate_max_clients,
)

logger = logging.getLogger("security.auth")

_SCRYPT_N = 2**14  # 16,384 (16 MiB memory per hash with r=8, p=1)
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 32 * 1024 * 1024
_SALT_BYTES = 16
_MAX_PASSWORD_LENGTH = 1_024
_MAX_TOKEN_LENGTH = 256
_DEFAULT_SESSION_TTL_SECONDS = 300.0
_DEFAULT_MAX_SESSIONS = 10_000


class AuthError(Exception):
    """Base exception for authentication configuration or registration errors."""


class PasswordPolicyError(AuthError):
    """Raised when a password violates type or length requirements."""


class DuplicateUserError(AuthError):
    """Raised when attempting to register a username that already exists."""


@dataclass(frozen=True)
class _UserRecord:
    """Immutable internal user record (never stores plaintext passwords)."""

    username: str
    password_hash: str
    role: str


@dataclass
class _SessionRecord:
    """Server-side opaque session record indexed solely by token SHA-256 digest."""

    username: str
    role: str
    created_at: float
    expires_at: float
    revoked: bool = False


def _validate_password(password: object) -> str:
    """Validate password is a non-empty bounded exact str."""
    if type(password) is not str:
        raise PasswordPolicyError(
            f"Password must be an exact str, got {type(password).__name__}."
        )
    if not password:
        raise PasswordPolicyError("Password must not be empty.")
    if len(password) > _MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must not exceed {_MAX_PASSWORD_LENGTH} characters."
        )
    return password


def hash_password(password: str) -> str:
    """Hash *password* with ``hashlib.scrypt`` and a unique random 16-byte salt.

    Returns a self-describing string:
        ``scrypt$<n>$<r>$<p>$<salt_b64>$<digest_b64>``
    """
    validated = _validate_password(password)
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.scrypt(
        validated.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        maxmem=_SCRYPT_MAXMEM,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${digest_b64}"


def verify_password(password: object, stored_hash: object) -> bool:
    """Verify *password* against a ``scrypt`` *stored_hash* in constant time."""
    if type(password) is not str or not password or len(password) > _MAX_PASSWORD_LENGTH:
        return False
    if type(stored_hash) is not str:
        return False

    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False

    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        # Guard against malformed stored parameters causing excessive memory use.
        if n < 2 or (n & (n - 1)) != 0 or n > 2**16:
            return False
        if r < 1 or r > 16 or p < 1 or p > 8:
            return False
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[5].encode("ascii"))
        if not salt or not expected:
            return False
        computed = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=_SCRYPT_MAXMEM,
        )
    except (ValueError, UnicodeEncodeError):
        return False

    return hmac.compare_digest(expected, computed)


def _hash_session_token(token: str) -> str:
    """Compute the SHA-256 hex digest of a high-entropy CSPRNG session token."""
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _is_valid_token_input(token: object) -> bool:
    """Return True if *token* is a bounded ASCII string safe to hash."""
    if type(token) is not str or not token or len(token) > _MAX_TOKEN_LENGTH:
        return False
    try:
        token.encode("ascii")
    except UnicodeEncodeError:
        return False
    return True


def _log_auth_event(
    level: int,
    event: str,
    *,
    hmac_key: bytes,
    reason: str,
    username: str | None = None,
    network_id: str | None = None,
    role: str | None = None,
) -> None:
    """Emit structured JSON log without passwords, hashes, raw tokens, or PII."""
    payload: dict[str, Any] = {"event": event, "reason": reason}
    if username is not None:
        payload["client_ref"] = _hmac_identifier(username, hmac_key)
    if network_id is not None:
        payload["network_ref"] = _hmac_identifier(network_id, hmac_key)
    if role is not None:
        payload["role"] = role
    logger.log(level, json.dumps(payload, separators=(",", ":"), ensure_ascii=True))


class AuthService:
    """Thread-safe in-memory authentication and opaque session service.

    Produces server-verified ``VerifiedIdentity`` instances consumed directly
    by ``secure_action``. Stores only ``scrypt`` password hashes and SHA-256
    session token digests—never plaintext passwords or raw tokens.
    """

    def __init__(
        self,
        *,
        session_ttl_seconds: float = _DEFAULT_SESSION_TTL_SECONDS,
        max_sessions: int = _DEFAULT_MAX_SESSIONS,
        log_hmac_key: bytes | None = None,
    ) -> None:
        self._session_ttl_seconds = validate_cooldown_seconds(session_ttl_seconds)
        self._max_sessions = validate_max_clients(max_sessions)
        self._log_hmac_key = _resolve_log_hmac_key(log_hmac_key)
        self._users: dict[str, _UserRecord] = {}
        self._sessions: OrderedDict[str, _SessionRecord] = OrderedDict()
        self._lock = threading.Lock()
        # Dummy scrypt hash mitigates username-enumeration timing differences.
        self._dummy_password_hash = hash_password(secrets.token_urlsafe(32))

    def __repr__(self) -> str:
        return "AuthService(<redacted>)"

    @property
    def session_ttl_seconds(self) -> float:
        """Read-only absolute session lifetime in seconds."""
        return self._session_ttl_seconds

    @property
    def max_sessions(self) -> int:
        """Read-only upper bound on tracked session entries."""
        return self._max_sessions

    def _evict_if_full(self, now: float) -> None:
        """Keep tracked session count bounded while holding ``self._lock``."""
        if len(self._sessions) < self._max_sessions:
            return

        # Evict expired or revoked records first before active sessions.
        inactive_keys = [
            key
            for key, record in self._sessions.items()
            if record.revoked or now >= record.expires_at
        ]
        for key in inactive_keys:
            del self._sessions[key]

        while len(self._sessions) >= self._max_sessions:
            self._sessions.popitem(last=False)

    def register_user(self, username: str, password: str, role: str) -> None:
        """Register a user with a unique username, scrypt-hashed password, and role."""
        validated_user = validate_client_id(username, field_name="username")
        validated_role = validate_identifier(role, field_name="role")
        password_hash = hash_password(password)

        with self._lock:
            if validated_user in self._users:
                raise DuplicateUserError(f"User '{validated_user}' already exists.")
            self._users[validated_user] = _UserRecord(
                username=validated_user,
                password_hash=password_hash,
                role=validated_role,
            )

        _log_auth_event(
            logging.INFO,
            "user_registered",
            hmac_key=self._log_hmac_key,
            reason="registered",
            username=validated_user,
            role=validated_role,
        )

    def login(
        self,
        username: str,
        password: str,
        *,
        network_id: str | None = None,
    ) -> str | None:
        """Authenticate credentials and return a new opaque session token, or None."""
        safe_network = (
            validate_client_id(network_id, field_name="network_id")
            if network_id is not None
            else None
        )

        if type(username) is not str:
            _log_auth_event(
                logging.WARNING,
                "login_failure",
                hmac_key=self._log_hmac_key,
                reason="invalid_username_type",
                network_id=safe_network,
            )
            return None

        with self._lock:
            user = self._users.get(username)

        target_hash = user.password_hash if user is not None else self._dummy_password_hash
        password_ok = verify_password(password, target_hash)

        if user is None or not password_ok:
            _log_auth_event(
                logging.WARNING,
                "login_failure",
                hmac_key=self._log_hmac_key,
                reason="invalid_credentials",
                username=user.username if user is not None else None,
                network_id=safe_network,
            )
            return None

        raw_token = secrets.token_urlsafe(32)
        token_digest = _hash_session_token(raw_token)
        now = time.monotonic()

        with self._lock:
            self._evict_if_full(now)
            self._sessions[token_digest] = _SessionRecord(
                username=user.username,
                role=user.role,
                created_at=now,
                expires_at=now + self._session_ttl_seconds,
                revoked=False,
            )

        _log_auth_event(
            logging.INFO,
            "login_success",
            hmac_key=self._log_hmac_key,
            reason="session_issued",
            username=user.username,
            network_id=safe_network,
            role=user.role,
        )
        return raw_token

    def verify_session(
        self,
        token: str | None,
        *,
        network_id: str | None = None,
    ) -> VerifiedIdentity:
        """Resolve an opaque session token into a server-verified ``VerifiedIdentity``.

        - Missing or unknown tokens -> ``authenticated=False, session_active=False`` (401).
        - Expired or revoked tokens -> ``authenticated=True, session_active=False`` (401).
        - Active valid tokens -> ``authenticated=True, session_active=True`` (proceeds
          to circuit breaker and RBAC authorization checks).
        """
        safe_network = (
            validate_client_id(network_id, field_name="network_id")
            if network_id is not None
            else None
        )

        if not _is_valid_token_input(token):
            _log_auth_event(
                logging.WARNING,
                "session_verify_failure",
                hmac_key=self._log_hmac_key,
                reason="missing_or_malformed_token",
                network_id=safe_network,
            )
            return VerifiedIdentity(
                authenticated=False,
                session_active=False,
                network_id=safe_network,
            )

        assert token is not None  # narrowed by _is_valid_token_input
        token_digest = _hash_session_token(token)
        now = time.monotonic()

        with self._lock:
            record = self._sessions.get(token_digest)
            if record is not None:
                self._sessions.move_to_end(token_digest)

        if record is None:
            _log_auth_event(
                logging.WARNING,
                "session_verify_failure",
                hmac_key=self._log_hmac_key,
                reason="unknown_session_token",
                network_id=safe_network,
            )
            return VerifiedIdentity(
                authenticated=False,
                session_active=False,
                network_id=safe_network,
            )

        if record.revoked:
            _log_auth_event(
                logging.WARNING,
                "session_verify_failure",
                hmac_key=self._log_hmac_key,
                reason="session_revoked",
                username=record.username,
                network_id=safe_network,
            )
            return VerifiedIdentity(
                authenticated=True,
                session_active=False,
                client_id=record.username,
                role=record.role,
                network_id=safe_network,
            )

        if now >= record.expires_at:
            _log_auth_event(
                logging.WARNING,
                "session_verify_failure",
                hmac_key=self._log_hmac_key,
                reason="session_expired",
                username=record.username,
                network_id=safe_network,
            )
            return VerifiedIdentity(
                authenticated=True,
                session_active=False,
                client_id=record.username,
                role=record.role,
                network_id=safe_network,
            )

        _log_auth_event(
            logging.INFO,
            "session_verify_success",
            hmac_key=self._log_hmac_key,
            reason="session_active",
            username=record.username,
            network_id=safe_network,
            role=record.role,
        )
        return VerifiedIdentity(
            authenticated=True,
            session_active=True,
            client_id=record.username,
            role=record.role,
            network_id=safe_network,
        )

    def logout(self, token: str | None) -> bool:
        """Revoke the session associated with *token*; return True if newly revoked."""
        if not _is_valid_token_input(token):
            return False

        assert token is not None
        token_digest = _hash_session_token(token)

        with self._lock:
            record = self._sessions.get(token_digest)
            if record is None or record.revoked:
                return False
            record.revoked = True
            username = record.username

        _log_auth_event(
            logging.INFO,
            "logout_success",
            hmac_key=self._log_hmac_key,
            reason="session_revoked",
            username=username,
        )
        return True

    def revoke_user_sessions(self, username: str) -> int:
        """Revoke every active session belonging to *username*; return count revoked."""
        validated_user = validate_client_id(username, field_name="username")
        revoked_count = 0

        with self._lock:
            for record in self._sessions.values():
                if record.username == validated_user and not record.revoked:
                    record.revoked = True
                    revoked_count += 1

        _log_auth_event(
            logging.INFO,
            "user_sessions_revoked",
            hmac_key=self._log_hmac_key,
            reason="revoked_all_sessions",
            username=validated_user,
        )
        return revoked_count

    def active_session_count(self) -> int:
        """Return the number of non-revoked, unexpired sessions."""
        now = time.monotonic()
        with self._lock:
            return sum(
                1
                for record in self._sessions.values()
                if not record.revoked and now < record.expires_at
            )
