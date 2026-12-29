"""
User-authentication policy and FastAPI dependencies (Phase 5a).

This sits *alongside* the API-key policy in :mod:`.policies` — it does not
replace it. The combined dependencies (``require_api_key_or_user`` etc.)
accept *either* a valid API key (server-to-server) *or* a valid user JWT
(browser), so the existing API-key flow keeps working unchanged.

Auth-state matrix for a protected route:

    user_auth_enabled  auth_enabled   behaviour
    ─────────────────  ────────────   ─────────────────────────────────────
    False              False          closed: 503 — open only under the
                                      development bypass (debug mode,
                                      IOC_WEB_DEV_ALLOW_UNAUTHENTICATED)
    False              True           API key required
    True               False          user JWT required
    True               True           API key OR user JWT accepted

Admin routes never accept an anonymous request, in any of these states.

Nothing here logs a password, token, or JWT secret.
"""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import logging
from dataclasses import dataclass, field
from typing import Optional

from fastapi import Depends, Request

from ...settings import WebSettings
from ..deps import get_settings
from . import totp
from .auth import (
    AdminAnalysisNotAllowedError,
    AuthForbiddenError,
    AuthRequiredError,
    AuthUnavailableError,
    MfaRequiredError,
    Principal,
    ManagerAdminRequiredError,
    SystemAdminRequiredError,
    anonymous,
)
from .jwt_tokens import (
    ACCESS_TOKEN_TYPE,
    ALLOWED_ALGORITHMS,
    DecodedToken,
    TokenError,
    decode_token,
)
from .account_store import AccountRecord, AccountStore, AccountStoreUnavailable
from ..middleware.logging import _client_ip_hash
from .password import hash_password, needs_rehash, verify_password
from .policies import _extract_header, dev_auth_bypass_active
from .token_store import family_key
from .secret_strength import (
    accepted_api_keys,
    api_key_problem,
    is_public_secret,
    is_strong_secret,
)

log = logging.getLogger("ioc_enricher.web.auth")

# Roles, ordered weakest -> strongest. "user" is the everyday role every
# public registration gets; it is never taken from a request.
ROLE_USER = "user"
ROLE_ANALYST = "analyst"
ROLE_ADMIN = "admin"
_VALID_ROLES = frozenset({ROLE_USER, ROLE_ANALYST, ROLE_ADMIN})

# Only symmetric HMAC algorithms are supported: the signing key is a shared
# secret string. Asymmetric algorithms (RS*/ES*/PS*/EdDSA) and ``none`` are
# rejected outright so a misconfigured env var can never enable algorithm
# confusion or unsigned tokens.
ALLOWED_JWT_ALGORITHMS = ALLOWED_ALGORITHMS


@dataclass(frozen=True)
class AuthenticatedUser:
    """A successfully authenticated browser user."""

    username: str
    role: str
    # Stored (registered) accounts only; None for the env bootstrap admin.
    email: Optional[str] = None
    email_verified: Optional[bool] = None
    # A pending SOC request (grants nothing until an admin approves it).
    role_request: Optional[str] = None
    # Database id of a stored account; None for the env bootstrap admin.
    account_id: Optional[int] = None
    # A TOTP second factor is set up (stored account, or the bootstrap
    # admin's env secret) / this session passed it (token ``mfa`` claim).
    mfa_enabled: bool = False
    mfa_authenticated: bool = False


class EmailNotVerified(Exception):
    """The password was right but the account's e-mail is not verified."""


# ---------------------------------------------------------------------------
# Configuration guards
# ---------------------------------------------------------------------------

class AuthConfigError(Exception):
    """
    Raised when the auth configuration is unusable: mapped to 503 when user
    auth is misconfigured, or raised from ``create_app`` for a setting that
    must never reach production.
    """


def is_strong_jwt_secret(secret: Optional[str]) -> bool:
    """Return ``True`` iff *secret* meets the strong-secret bar."""
    return is_strong_secret(secret)


def assert_jwt_secret_usable(settings: WebSettings) -> str:
    """
    Validate the configured JWT secret and return it.

    Raises :class:`AuthConfigError` when:

    * no secret is configured,
    * the secret is a documented placeholder or a well-known weak value — in
      every mode, debug included, because such a value is public, or
    * the secret is otherwise weak (short, repetitive, sequential). Debug
      mode is held to the same bar; only an explicit
      ``require_strong_jwt_secret_in_prod=False`` in a production-like
      deployment skips this check.
    """
    secret = settings.jwt_secret_key
    if not secret:
        raise AuthConfigError("JWT signing secret is not configured.")

    if is_public_secret(secret):
        raise AuthConfigError(
            "JWT signing secret is a placeholder or a well-known weak value."
        )

    # A generated secret costs nothing locally, while a guessable one mints
    # valid admin tokens wherever the debug configuration ends up running.
    enforce_strength = settings.debug or settings.require_strong_jwt_secret_in_prod
    if enforce_strength and not is_strong_jwt_secret(secret):
        raise AuthConfigError(
            "JWT signing secret is too weak: use at least 32 generated random "
            "characters."
        )
    return secret


@dataclass(frozen=True)
class JwtConfig:
    """A validated (secret, algorithm) pair. Never logged or serialised."""

    secret: str = field(repr=False)
    algorithm: str


def resolve_jwt_config(settings: WebSettings) -> JwtConfig:
    """
    Single source of truth for the JWT signing policy.

    Every code path that mints *or* verifies a token must go through here so
    the secret-strength and algorithm rules cannot drift apart between the
    ``/auth/*`` routes and the protected-route dependencies.

    Raises :class:`AuthConfigError` when the algorithm is not an allowed HMAC
    algorithm (enforced even in debug) or the secret is missing / too weak
    (see :func:`assert_jwt_secret_usable`).
    """
    algorithm = settings.jwt_algorithm
    if algorithm not in ALLOWED_JWT_ALGORITHMS:
        raise AuthConfigError("JWT algorithm is not an allowed HMAC algorithm.")
    secret = assert_jwt_secret_usable(settings)
    return JwtConfig(secret=secret, algorithm=algorithm)


def assert_dev_auth_bypass_allowed(settings: WebSettings) -> None:
    """
    Startup check: refuse to build the app when the development auth bypass
    is switched on outside debug mode — that must never reach production.
    """
    if settings.dev_allow_unauthenticated and not settings.debug:
        raise AuthConfigError(
            "IOC_WEB_DEV_ALLOW_UNAUTHENTICATED is for local development only and "
            "requires IOC_WEB_DEBUG=true; refusing to start."
        )


def log_auth_config_problems(settings: WebSettings) -> bool:
    """
    Startup check: log (without the secret) when no auth mode is configured or
    user auth is enabled but the JWT configuration is unusable. Returns
    ``True`` when the configuration is usable.

    The app still starts so that ``/health`` stays reachable for operators,
    but every unusable path fails closed (503 on protected routes and
    ``/auth/*``, 403 on admin routes, no user principal) until it is fixed.
    """
    if settings.auth_enabled:
        _log_refused_api_keys(settings)
    if not settings.user_auth_enabled:
        if settings.auth_enabled:
            return True
        if dev_auth_bypass_active(settings):
            log.warning(
                "auth-dev-bypass: IOC_WEB_DEV_ALLOW_UNAUTHENTICATED is on, so "
                "every non-admin endpoint is public; admin endpoints stay "
                "closed. Local development only."
            )
            return True
        log.error(
            "auth-not-configured: neither API-key nor user authentication is "
            "enabled; protected endpoints answer 503 and admin endpoints 403. "
            "Set IOC_WEB_AUTH_ENABLED or IOC_WEB_USER_AUTH_ENABLED."
        )
        return False
    try:
        resolve_jwt_config(settings)
    except AuthConfigError as exc:
        log.error("auth-misconfigured: %s User authentication is disabled "
                  "until this is fixed.", exc)
        return False
    return True


def _log_refused_api_keys(settings: WebSettings) -> None:
    """Startup notice for configured keys that authenticate nothing (counts only)."""
    refused = {"API key(s)": settings.api_keys, "admin key(s)": settings.admin_api_keys}
    parts = []
    for label, keys in refused.items():
        problems = [api_key_problem(key, settings) for key in keys]
        bad = [p for p in problems if p]
        if bad:
            reasons = ", ".join(sorted(set(bad)))
            parts.append(f"{len(bad)} of {len(keys)} {label} ({reasons})")
    if parts:
        log.warning(
            "api-key-rejected: %s ignored — documented placeholders and weak keys "
            "never authenticate. Generate keys with "
            "python -c \"import secrets; print(secrets.token_urlsafe(32))\".",
            "; ".join(parts),
        )


# ---------------------------------------------------------------------------
# Bootstrap user authentication
# ---------------------------------------------------------------------------

def authenticate_bootstrap_user(
    settings: WebSettings, username: str, password: str
) -> Optional[AuthenticatedUser]:
    """
    Verify *username*/*password* against the configured bootstrap admin.

    Returns an :class:`AuthenticatedUser` on success, ``None`` on any failure.
    The failure path is deliberately uniform (no "unknown user" vs "bad
    password" distinction) so the caller can return a single generic 401.
    """
    expected_username = settings.bootstrap_admin_username
    stored_hash = settings.bootstrap_admin_password_hash
    if not expected_username or not stored_hash:
        return None
    if not username or not password:
        return None

    # Compare username case-sensitively but still run verify_password even on
    # a username mismatch so timing does not reveal which field was wrong.
    username_ok = username == expected_username
    password_ok = verify_password(password, stored_hash)
    if not (username_ok and password_ok):
        return None

    return AuthenticatedUser(
        username=expected_username, role=_bootstrap_role(settings),
        mfa_enabled=bootstrap_mfa_secret(settings) is not None,
    )


def bootstrap_mfa_secret(settings: WebSettings) -> Optional[str]:
    """The bootstrap admin's TOTP secret, or ``None`` when unset or unusable
    (not base32, or under 128 bits) — never a weak second factor."""
    secret = settings.bootstrap_admin_totp_secret
    return secret if secret and totp.is_valid_secret(secret) else None


# Verified against when no stored account matches, so a login for an unknown
# user costs the same Argon2 work as one for a real user.
_DUMMY_HASH: Optional[str] = None


def _dummy_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("ioc-enricher-timing-equaliser")
    return _DUMMY_HASH


def _stored_user(record: AccountRecord) -> AuthenticatedUser:
    role = record.role if record.role in _VALID_ROLES else ROLE_USER
    return AuthenticatedUser(
        username=record.username,
        role=role,
        email=record.email,
        email_verified=record.email_verified,
        role_request=record.requested_role,
        account_id=record.id,
        mfa_enabled=record.mfa_enabled,
    )


def _lookup_login(store: AccountStore, identifier: str) -> Optional[AccountRecord]:
    if "@" in identifier:
        return store.get_by_email(identifier.strip().lower())
    return store.get_by_username(identifier)


def is_reserved_username(settings: WebSettings, username: str) -> bool:
    """A stored account can never shadow the bootstrap admin's name."""
    reserved = settings.bootstrap_admin_username
    return bool(reserved) and username.casefold() == reserved.casefold()


def authenticate_user(
    settings: WebSettings,
    store: Optional[AccountStore],
    identifier: str,
    password: str,
) -> Optional[AuthenticatedUser]:
    """
    Verify a login against the bootstrap admin, then the account database.

    *identifier* is a username or (stored accounts only) an e-mail address.
    Returns ``None`` on any credential failure (uniform 401). Raises
    :class:`EmailNotVerified` only after a correct password, and
    :class:`AccountStoreUnavailable` when the database cannot be read.
    """
    if not identifier or not password:
        return None
    if settings.bootstrap_admin_username and identifier == settings.bootstrap_admin_username:
        return authenticate_bootstrap_user(settings, identifier, password)

    record = _lookup_login(store, identifier) if store is not None else None
    if (
        record is None
        or not record.is_active
        or is_reserved_username(settings, record.username)
    ):
        verify_password(password, _dummy_hash())
        return None
    if not verify_password(password, record.password_hash):
        return None
    if not record.email_verified:
        raise EmailNotVerified()
    _upgrade_hash(store, record, password)
    return _stored_user(record)


def _upgrade_hash(store: AccountStore, record: AccountRecord, password: str) -> None:
    """After a correct password: re-hash one made with older Argon2
    parameters. Best effort — a failure never blocks the login. The new hash
    changes the credential fingerprint, so the account's other sessions end
    once (as after a password change)."""
    if not needs_rehash(record.password_hash):
        return
    try:
        store.upgrade_password_hash(record.id, record.password_hash, hash_password(password))
    except AccountStoreUnavailable:
        log.warning("password-rehash-skipped: account store unavailable")


def _bootstrap_role(settings: WebSettings) -> str:
    role = settings.bootstrap_admin_role
    return role if role in _VALID_ROLES else ROLE_ADMIN


def current_account(
    settings: WebSettings, username: str, store: Optional[AccountStore] = None
) -> Optional[AuthenticatedUser]:
    """
    Return the *current* state of account *username*, or ``None`` if it no
    longer exists / can no longer log in.

    Used on refresh so role changes and account removal take effect at the
    next rotation instead of being carried forward forever by the token.
    """
    resolved = _resolve_account(settings, username, store)
    return resolved[0] if resolved else None


def _resolve_account(
    settings: WebSettings, username: str, store: Optional[AccountStore]
) -> Optional[tuple[AuthenticatedUser, Optional[AccountRecord]]]:
    """The account *username* names now, with its stored record if any."""
    expected_username = settings.bootstrap_admin_username
    if expected_username and username == expected_username:
        if not settings.bootstrap_admin_password_hash:
            return None
        user = AuthenticatedUser(
            username=expected_username, role=_bootstrap_role(settings),
            mfa_enabled=bootstrap_mfa_secret(settings) is not None,
        )
        return user, None
    if store is None or not username or is_reserved_username(settings, username):
        return None
    try:
        record = store.get_by_username(username)
    except AccountStoreUnavailable:
        return None
    # Token subjects are canonical usernames: require an exact match.
    if (
        record is None
        or record.username != username
        or not record.is_active
        or not record.email_verified
    ):
        return None
    return _stored_user(record), record


def credential_fingerprint(settings: WebSettings, secret: str) -> Optional[str]:
    """
    Fingerprint of the bootstrap account's current credential, carried by
    every issued token as the ``cfp`` claim: changing the password hash (or
    the username) ends the sessions issued before. It is an HMAC keyed with
    the signing secret, so the claim says nothing about the hash itself.
    """
    username = settings.bootstrap_admin_username
    stored_hash = settings.bootstrap_admin_password_hash
    if not username or not stored_hash or not secret:
        return None
    message = f"ioc-enricher-credential:{len(username)}:{username}:{stored_hash}"
    digest = hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()[:32]


def stored_credential_fingerprint(record: AccountRecord, secret: str) -> Optional[str]:
    """``cfp`` claim for a stored account: a password reset ends its sessions."""
    if not secret:
        return None
    message = (
        f"ioc-enricher-account-credential:{record.id}:{len(record.username)}:"
        f"{record.username}:{record.password_hash}"
    )
    # "Sign out everywhere" moves this timestamp: every token issued before
    # it stops matching. Absent (never used) keeps older tokens valid.
    if record.sessions_valid_after:
        message += f":sessions-after:{record.sessions_valid_after}"
    digest = hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()[:32]


def fingerprint_for(
    settings: WebSettings, username: str, secret: str, store: Optional[AccountStore] = None
) -> Optional[str]:
    """The ``cfp`` claim tokens for account *username* must carry now."""
    resolved = _resolve_account(settings, username, store)
    if resolved is None:
        return None
    record = resolved[1]
    if record is None:
        return credential_fingerprint(settings, secret)
    return stored_credential_fingerprint(record, secret)


def account_for_token(
    settings: WebSettings, decoded: DecodedToken, store: Optional[AccountStore] = None
) -> Optional[AuthenticatedUser]:
    """
    The current account a decoded token may act for, or ``None``.

    The account must still exist and the token must carry the fingerprint of
    its current credential; a token issued before a password change (or
    without a fingerprint) authenticates nothing.
    """
    resolved = _resolve_account(settings, decoded.subject, store)
    if resolved is None:
        return None
    account, record = resolved
    try:
        secret = resolve_jwt_config(settings).secret
    except AuthConfigError:
        return None
    if record is None:
        expected = credential_fingerprint(settings, secret)
    else:
        expected = stored_credential_fingerprint(record, secret)
    if not expected or not decoded.credential:
        return None
    if not hmac.compare_digest(decoded.credential, expected):
        return None
    return account


# ---------------------------------------------------------------------------
# Bearer-token extraction
# ---------------------------------------------------------------------------

def _extract_bearer(request: Request) -> Optional[str]:
    """Pull the bearer token from the ``Authorization`` header, if present."""
    raw = request.headers.get("Authorization")
    if not raw:
        return None
    parts = raw.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    if not token or "\r" in token or "\n" in token:
        return None
    return token


def decode_access_from_request(
    request: Request, settings: WebSettings
) -> Optional[DecodedToken]:
    """
    Decode a valid *access* JWT from the request, or return ``None``.

    Returns ``None`` for both "no token presented" and "token invalid" — the
    caller decides whether the absence is a 401.
    """
    token = _extract_bearer(request)
    if not token:
        return None
    try:
        # Same policy as the /auth routes: a weak secret or disallowed
        # algorithm means *no* token is trusted (fail closed).
        config = resolve_jwt_config(settings)
    except AuthConfigError:
        return None
    try:
        return decode_token(
            token,
            secret=config.secret,
            algorithm=config.algorithm,
            expected_type=ACCESS_TOKEN_TYPE,
        )
    except TokenError:
        return None


# ---------------------------------------------------------------------------
# FastAPI dependencies
# ---------------------------------------------------------------------------

def get_current_user(
    request: Request,
    settings: WebSettings = Depends(get_settings),
) -> Optional[AuthenticatedUser]:
    """
    Return the authenticated user if a valid access token is present, else
    ``None``. Never raises — use :func:`require_user` to enforce presence.
    """
    if not settings.user_auth_enabled:
        return None
    decoded = decode_access_from_request(request, settings)
    if decoded is None:
        return None
    # A token ended by logout authenticates nothing for the rest of its life.
    # The denylist fails closed: an unanswerable check counts as revoked.
    denylist = getattr(request.app.state, "token_denylist", None)
    if denylist is not None and denylist.is_revoked(decoded.jti):
        return None
    # Nor does any token of a family ended by logout or a refresh reuse.
    if denylist is not None and decoded.family and denylist.is_revoked(family_key(decoded.family)):
        return None
    # The token must belong to the account as it is now; its role is the
    # account's current one. Whether the session passed a second factor
    # comes from the token.
    user = account_for_token(settings, decoded, account_store(request))
    if user is None:
        return None
    return dataclasses.replace(user, mfa_authenticated=decoded.mfa)


def account_store(request: Request) -> Optional[AccountStore]:
    """The app's account database, or ``None`` when none is configured."""
    return getattr(request.app.state, "account_store", None)


def require_user(
    request: Request,
    settings: WebSettings = Depends(get_settings),
) -> AuthenticatedUser:
    """Dependency: require a valid user access token."""
    user = get_current_user(request, settings)
    if user is None:
        raise AuthRequiredError("A valid access token is required.")
    return user


def require_admin_user(
    request: Request,
    settings: WebSettings = Depends(get_settings),
) -> AuthenticatedUser:
    """Dependency: require a valid user access token with the admin role."""
    user = require_user(request, settings)
    if user.role != ROLE_ADMIN:
        raise AuthForbiddenError("Administrator privileges are required.")
    require_admin_mfa(settings, user)
    return user


ADMIN_LEVEL_SYSTEM = "system"
ADMIN_LEVEL_MANAGER = "manager"


def is_system_admin(settings: WebSettings, user: AuthenticatedUser) -> bool:
    """The env bootstrap admin. It lives in the environment, never in the
    database (its name is reserved there): no account id and no e-mail."""
    return (
        user.role == ROLE_ADMIN
        and bool(settings.bootstrap_admin_username)
        and user.username == settings.bootstrap_admin_username
        and user.account_id is None
        and user.email is None
    )


def admin_level(settings: WebSettings, user: AuthenticatedUser) -> Optional[str]:
    """"system" (bootstrap) or "manager" (stored admin); None for others."""
    if user.role != ROLE_ADMIN:
        return None
    return ADMIN_LEVEL_SYSTEM if is_system_admin(settings, user) else ADMIN_LEVEL_MANAGER


def require_system_admin(settings: WebSettings, user: AuthenticatedUser) -> None:
    if not is_system_admin(settings, user):
        raise SystemAdminRequiredError(
            "Bu işlem yalnızca Sistem Yöneticisine açıktır."
        )


def require_manager_admin(settings: WebSettings, user: AuthenticatedUser) -> None:
    """For a user who already passed :func:`require_admin_user`."""
    if admin_level(settings, user) != ADMIN_LEVEL_MANAGER:
        raise ManagerAdminRequiredError(
            "Bu işlem yalnızca Yönetici hesaplarına açıktır; Sistem Yöneticisi yapamaz."
        )


def refuse_admin_analysis(user: AuthenticatedUser) -> None:
    """Administrators of either level do not analyse, nor store or check
    provider keys (keys saved before stay, unused, for when the role ends)."""
    if user.role == ROLE_ADMIN:
        raise AdminAnalysisNotAllowedError(
            "Yönetici hesapları IOC analizi yapamaz, provider key kaydedemez ve "
            "doğrulayamaz. Bunun için kullanıcı veya SOC analisti hesabı kullanın."
        )


def require_admin_mfa(settings: WebSettings, user: AuthenticatedUser) -> None:
    """
    With ``require_admin_mfa`` an admin route needs an account with a second
    factor *and* a session that passed it: a session from before enrollment
    (or one whose factor was since removed) must sign in again.
    """
    if settings.require_admin_mfa and not (user.mfa_enabled and user.mfa_authenticated):
        raise MfaRequiredError(
            "Yönetici işlemleri için iki aşamalı doğrulama gerekli: "
            "kurun ve yeniden giriş yapın."
        )


def user_subject(user: AuthenticatedUser) -> str:
    """
    The stable identity a signed-in user owns resources under: the account's
    database id (never reused: AUTOINCREMENT), or the bootstrap admin's name.
    """
    if user.account_id is not None:
        return f"user:{user.account_id}"
    return f"bootstrap:{user.username.casefold()}"


# --- combined API-key OR user-JWT policies ---------------------------------

def require_api_key_or_user(
    request: Request,
    settings: WebSettings = Depends(get_settings),
) -> Principal:
    """
    Dependency for standard protected routes.

    Accepts a valid API key (server-to-server) OR a valid user access token
    (browser). When neither auth mode is enabled the route fails closed
    (503), unless the development bypass is active.
    """
    api_key_active = settings.auth_enabled
    user_active = settings.user_auth_enabled

    if not api_key_active and not user_active:
        if dev_auth_bypass_active(settings):
            return anonymous()
        raise AuthUnavailableError("Authentication is not configured on this server.")

    # Try user JWT first — it is the browser path and never logs on miss.
    if user_active:
        user = get_current_user(request, settings)
        if user is not None:
            return Principal(auth_type="user", scope=user.role, subject=user_subject(user))

    # Then the API-key path.
    if api_key_active:
        candidate = _extract_header(request, settings.api_key_header_name)
        if candidate:
            from .auth import match_api_key

            if match_api_key(candidate, accepted_api_keys(settings.api_keys, settings)):
                # Every API key is one server-to-server client (keys rotate
                # without orphaning that client's reports). The daily IOC
                # quota is per key, under a hash prefix — never the key.
                request.state.quota_subject = (
                    "api_key:" + hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:16]
                )
                return Principal(auth_type="api_key", scope="api", subject="api_key")
            _log_invalid(request, scope="api")
            raise AuthForbiddenError("Invalid or insufficient API key.")

    # Nothing valid presented.
    raise AuthRequiredError("Authentication is required for this endpoint.")


def require_admin_api_key_or_admin_user(
    request: Request,
    settings: WebSettings = Depends(get_settings),
) -> Principal:
    """
    Dependency for admin routes (``DELETE /cache``).

    Accepts a valid *admin* API key OR a valid user token of the bootstrap
    ("system") admin; stored admins ("manager") get a 403. Fails closed when no auth mode is enabled — the development bypass
    included — or admin auth is enabled but unconfigured.
    """
    api_key_active = settings.auth_enabled
    user_active = settings.user_auth_enabled

    if not api_key_active and not user_active:
        _log_invalid(request, scope="admin-unconfigured")
        raise AuthForbiddenError("Admin operations are not configured.")

    # User JWT path — admin role required.
    if user_active:
        user = get_current_user(request, settings)
        if user is not None:
            if user.role == ROLE_ADMIN:
                require_admin_mfa(settings, user)
                require_system_admin(settings, user)
                return Principal(
                    auth_type="user", scope=ROLE_ADMIN, subject=user_subject(user)
                )
            _log_invalid(request, scope="admin")
            raise AuthForbiddenError("Administrator privileges are required.")

    # Admin API-key path. Refused (placeholder or weak) admin keys count as
    # not configured.
    if api_key_active:
        admin_keys = accepted_api_keys(settings.admin_api_keys, settings)
        if not admin_keys:
            _log_invalid(request, scope="admin-unconfigured")
            raise AuthForbiddenError("Admin operations are not configured.")
        candidate = _extract_header(request, settings.admin_api_key_header_name)
        if candidate:
            from .auth import match_api_key

            if match_api_key(candidate, admin_keys):
                return Principal(auth_type="api_key", scope="admin")
            _log_invalid(request, scope="admin")
            raise AuthForbiddenError("Invalid or insufficient admin API key.")

    raise AuthRequiredError("Administrator authentication is required.")


def _log_invalid(request: Request, *, scope: str) -> None:
    """Emit a safe audit line — never includes the candidate credential."""
    rid = getattr(request.state, "request_id", None)
    # The access log's HMAC pseudonym, never the raw address.
    key = getattr(request.app.state, "ip_hash_key", None)
    client = _client_ip_hash(request, key.encode("utf-8")) if key else "unknown"
    log.warning(
        "invalid-auth-attempt rid=%s scope=%s client=%s path=%s",
        rid,
        scope,
        client,
        request.url.path,
    )
