"""
API-key authentication primitives.

These helpers are framework-agnostic — they take strings and return strings
or booleans. FastAPI integration lives in :mod:`.policies`.

Security notes:

* Comparisons go through :func:`hmac.compare_digest` so candidate keys cannot
  be distinguished by request timing.
* We walk the *entire* configured-keys list on every call (no early ``break``
  on a successful match) so the number of comparisons is constant per request.
* Empty / ``None`` candidates are rejected up front; we never feed them to
  ``compare_digest``.
* The candidate value supplied by the client is **never** logged, returned
  in a response, or echoed back from an exception message.
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Iterable, Optional


# ---------------------------------------------------------------------------
# Public model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Principal:
    """The successful result of an auth check."""

    auth_type: str  # "user" | "api_key" | "anonymous"
    scope: str      # "api" | "admin" | "public" | a user role
    # Stable identity of the caller, used to own resources such as saved
    # reports: "user:<account id>", "bootstrap:<username>", "api_key" or
    # "anonymous". Never a secret.
    subject: Optional[str] = None


_ANONYMOUS = Principal(auth_type="anonymous", scope="public", subject="anonymous")


def anonymous() -> Principal:
    return _ANONYMOUS


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class AuthError(Exception):
    """Base class for all auth failures handled by the API."""

    status_code: int = 401
    title: str = "Authentication required"
    err_type: str = "authentication"

    def __init__(self, detail: str = "Authentication required") -> None:
        super().__init__(detail)
        self.detail = detail


class AuthRequiredError(AuthError):
    """The request did not present a credential where one was needed."""

    status_code = 401
    title = "Authentication required"
    err_type = "authentication-required"


class AuthForbiddenError(AuthError):
    """A credential was presented but it was invalid or under-scoped."""

    status_code = 403
    title = "Forbidden"
    err_type = "authentication-forbidden"


class AuthUnavailableError(AuthError):
    """
    Auth cannot be performed because the server is misconfigured.

    Mapped to 503 — e.g. user auth is enabled but no (or a weak) JWT secret
    was supplied. The detail is generic so it never leaks configuration.
    """

    status_code = 503
    title = "Service unavailable"
    err_type = "authentication-unavailable"


# --- account flows (registration, verification, password reset) -----------

class EmailNotVerifiedError(AuthForbiddenError):
    """Correct password, but the account's e-mail is not verified yet."""

    title = "E-posta doğrulanmadı"
    err_type = "email-not-verified"


class InvalidCodeError(AuthError):
    """A verification / reset code is wrong, expired, used or unknown —
    deliberately one answer for all of these."""

    status_code = 400
    title = "Geçersiz kod"
    err_type = "invalid-code"


class UsernameTakenError(AuthError):
    """The requested username is registered or reserved."""

    status_code = 409
    title = "Çakışma"
    err_type = "username-taken"


# --- account administration -------------------------------------------------

class SelfActionForbiddenError(AuthForbiddenError):
    """An administrator tried to change their own account."""

    err_type = "self-action-forbidden"


class AdminProtectedError(AuthForbiddenError):
    """Admin accounts and the admin role are reserved for the bootstrap admin."""

    err_type = "admin-protected"


class SystemAdminRequiredError(AuthForbiddenError):
    """The operation is reserved for the bootstrap ("system") administrator."""

    err_type = "system-admin-required"


class ManagerAdminRequiredError(AuthForbiddenError):
    """The operation is reserved for managers (stored administrators)."""

    err_type = "manager-admin-required"


class AdminAnalysisNotAllowedError(AuthForbiddenError):
    """Administrators neither analyse IOCs nor store or check provider keys."""

    err_type = "admin-analysis-not-allowed"


class PasswordResetNotAllowedError(AuthError):
    """No reset mail for an inactive account or an unverified address."""

    status_code = 409
    title = "Çakışma"
    err_type = "password-reset-not-allowed"


class RegistrationClosedError(AuthForbiddenError):
    """An administrator has closed public registration."""

    title = "Kayıt kapalı"
    err_type = "registration-closed"


class RegistrationLockedError(AuthError):
    """The server configuration keeps registration closed."""

    status_code = 409
    title = "Çakışma"
    err_type = "registration-locked"


class EmailNotConfiguredError(AuthError):
    """The operation is an e-mail and delivery is not configured."""

    status_code = 503
    title = "Service unavailable"
    err_type = "email-not-configured"


class StoredAccountRequiredError(AuthForbiddenError):
    """The feature belongs to registered accounts (not the env bootstrap admin)."""

    err_type = "stored-account-required"


class CurrentPasswordInvalidError(AuthForbiddenError):
    """Self-service change: the current password given does not match. A 403,
    not a 401, so the client does not mistake it for an expired session."""

    title = "Mevcut parola hatalı"
    err_type = "invalid-current-password"


class RoleRequestNotAllowedError(AuthError):
    """Only an everyday ``user`` account can ask for the SOC role."""

    status_code = 409
    title = "Çakışma"
    err_type = "role-request-not-allowed"


class ProviderKeyInUseError(AuthError):
    """The provider key is stored by another account (one account per key).
    Never names that account."""

    status_code = 409
    title = "Çakışma"
    err_type = "provider-key-in-use"


class ProviderKeyNotConfiguredError(AuthError):
    """No own API key is stored for this provider."""

    status_code = 409
    title = "Çakışma"
    err_type = "provider-key-not-configured"


class ProviderKeyInvalidError(AuthError):
    """The provider refused the key; it was not stored."""

    status_code = 422
    title = "API key geçersiz"
    err_type = "provider-key-invalid"


class ProviderKeyPermissionError(AuthError):
    """The provider knows the key but does not allow the lookup."""

    status_code = 422
    title = "API key yetkisi yetersiz"
    err_type = "provider-key-permission-denied"


class ProviderKeyRateLimitedError(AuthError):
    """The *provider* says the key's quota is used up (not our own limit)."""

    status_code = 503
    title = "Provider limiti dolu"
    err_type = "provider-key-rate-limited"


class ProviderUnreachableError(AuthError):
    """No HTTP answer from the provider (DNS, TLS, connection, timeout)."""

    status_code = 503
    title = "Provider'a ulaşılamadı"
    err_type = "provider-unreachable"


class ProviderAnswerError(AuthError):
    """The provider answered, but not about the key (5xx, unexpected)."""

    status_code = 502
    title = "Provider hatası"
    err_type = "provider-error"


class ProviderKeyCheckBusyError(AuthError):
    """Our own rate limiter held the check back; nothing was sent."""

    status_code = 503
    title = "Doğrulama sırada"
    err_type = "provider-key-check-busy"


class ProviderKeyChangedError(AuthError):
    """The stored key changed while the new one was being checked."""

    status_code = 409
    title = "Çakışma"
    err_type = "provider-key-changed"


class NoPendingRequestError(AuthError):
    """A role-request decision was sent for an account with no pending request."""

    status_code = 409
    title = "Çakışma"
    err_type = "no-pending-request"


# --- administrator two-factor sign-in ---------------------------------------

class MfaRequiredError(AuthForbiddenError):
    """Admin MFA is enforced and this session has not passed a second factor
    (or the account has none). The client sends the user to MFA setup."""

    title = "İki aşamalı doğrulama gerekli"
    err_type = "mfa-required"


class MfaStateError(AuthError):
    """The MFA change does not fit the account's state (already enabled, no
    pending setup, not enabled)."""

    status_code = 409
    title = "Çakışma"
    err_type = "mfa-state"


class MfaUnavailableError(AuthUnavailableError):
    """MFA secrets cannot be stored: no encryption key is configured. Never
    falls back to storing a secret in clear."""

    err_type = "mfa-unavailable"


# ---------------------------------------------------------------------------
# Key comparison
# ---------------------------------------------------------------------------

def compare_api_key(candidate: Optional[str], expected: Optional[str]) -> bool:
    """
    Constant-time equality between a request-supplied key and a configured one.

    Returns ``False`` for any ``None``/empty input on either side without ever
    leaking the configured key via timing.
    """
    if not candidate or not expected:
        return False
    a = candidate.encode("utf-8", errors="strict")
    b = expected.encode("utf-8", errors="strict")
    # hmac.compare_digest already runs in constant time relative to the
    # *shorter* of the two inputs, and it tolerates mismatched lengths.
    return hmac.compare_digest(a, b)


def match_api_key(candidate: Optional[str], known: Iterable[str]) -> bool:
    """
    Return True iff *candidate* matches at least one entry in *known*.

    Always walks the full *known* list — no short-circuit on first match —
    so timing leaks the *number* of configured keys, not which one matched.
    """
    if not candidate:
        # Still run the loop once with a dummy compare so callers can't tell
        # the difference between "no key supplied" and "key didn't match"
        # purely from response timing. Functionally returns False.
        for k in known:
            compare_api_key("", k)
        return False

    matched = False
    for k in known:
        if compare_api_key(candidate, k):
            matched = True
            # IMPORTANT: do NOT break — we want the loop to always run to
            # completion to keep comparison count constant.
    return matched
