"""
Tarayıcı kullanıcı-doğrulama (authentication) uç noktaları (Aşama 5a).

Rotalar (tümü ``{api_prefix}/auth`` altında):

- ``POST /auth/login``   — kullanıcı adı/şifre -> erişim token'ı + yenileme cookie'si
                           + CSRF cookie.
- ``POST /auth/refresh`` — yenileme cookie'si + CSRF header -> yeni erişim token'ı.
- ``POST /auth/logout``  — cookie'leri temizler; refresh token'ı ve ``Authorization``
                           başlığında sunulan access token'ı iptal eder.
- ``GET  /auth/me``      — geçerli kullanıcıyı döner (Bearer erişim token'ı).

Kayıt, e-posta doğrulama ve parola sıfırlama uçları :mod:`.accounts` içindedir.
Giriş hem env tabanlı bootstrap admin'i hem de hesap veritabanındaki
kullanıcıları (kullanıcı adı veya e-posta ile) kabul eder.

Token saklama anlaşması:

- **access token** JSON gövdesinde döner. Tarayıcı sadece bellekte tutar — burada
  cookie olarak ayarlanmaz.
- **refresh token** yalnızca httpOnly, SameSite cookie olarak teslim edilir — JS
  tarafından okunamaz.
- **CSRF token** okunabilir (non-httpOnly) cookie olarak verilir; tarayıcı
  refresh/logout sırasında bunu ``X-CSRF-Token`` başlığında geri gönderir.

``user_auth_enabled`` false ise her rota güvenli bir 404 döner. Etkin ancak JWT
secret eksik/zayıf ise rotalar güvenli bir 503 döner.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Literal, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from ....web.settings import WebSettings
from ..deps import get_settings
from ..middleware.rate_limit import charge_login_account
from ..security.account_store import AccountStoreUnavailable
from ..security.auth import (
    AuthForbiddenError,
    AuthRequiredError,
    AuthUnavailableError,
    EmailNotVerifiedError,
)
from ..security.csrf import create_csrf_token, verify_csrf
from ..security.device_cookie import known_device, remember_device
from ..security.jwt_tokens import (
    MFA_TOKEN_TTL,
    MFA_TOKEN_TYPE,
    REFRESH_TOKEN_TYPE,
    TokenError,
    create_access_token,
    create_mfa_token,
    create_refresh_token,
    decode_token,
)
from ..security.mfa import verify_second_factor
from ..security.token_store import TokenDenylist, TokenStoreUnavailable, family_key
from ..security.user_auth import (
    AuthConfigError,
    AuthenticatedUser,
    EmailNotVerified,
    JwtConfig,
    account_for_token,
    account_store,
    admin_level,
    authenticate_user,
    decode_access_from_request,
    fingerprint_for,
    require_user,
    resolve_jwt_config,
)

log = logging.getLogger("ioc_enricher.web.auth")

router = APIRouter(tags=["auth"], prefix="/auth")

_MAX_CRED_LEN = 256


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    username: str = Field(..., min_length=1, max_length=_MAX_CRED_LEN)
    password: str = Field(..., min_length=1, max_length=_MAX_CRED_LEN)


class UserInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    role: str
    # Registered accounts only. Omitted (not null) for the env bootstrap
    # admin.
    email: Optional[str] = None
    email_verified: Optional[bool] = None
    # Pending SOC request ("analyst"); omitted when there is none.
    role_request: Optional[str] = None
    # Administrators only ("system" | "manager"); omitted for everyone else.
    admin_level: Optional[Literal["system", "manager"]] = None

    @classmethod
    def of(cls, user: AuthenticatedUser, settings: WebSettings) -> "UserInfo":
        return cls(
            username=user.username,
            role=user.role,
            email=user.email,
            email_verified=user.email_verified,
            role_request=user.role_request,
            admin_level=admin_level(settings, user),
        )


class TokenResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserInfo


class MfaChallengeResponse(BaseModel):
    """Password verified; the account has a second factor. No session yet:
    send ``mfa_token`` with a code to ``POST /auth/login/mfa``."""

    model_config = ConfigDict(extra="forbid")

    mfa_required: Literal[True] = True
    mfa_token: str
    expires_in: int


class MfaLoginRequest(BaseModel):
    """The second step: the ``mfa_token`` and exactly one proof."""

    model_config = ConfigDict(extra="forbid")

    mfa_token: str = Field(..., min_length=1, max_length=4096)
    code: Optional[str] = Field(None, pattern=r"^[0-9]{6}$")
    recovery_code: Optional[str] = Field(None, min_length=1, max_length=64)

    @model_validator(mode="after")
    def _one_proof(self) -> "MfaLoginRequest":
        if (self.code is None) == (self.recovery_code is None):
            raise ValueError("send exactly one of code or recovery_code")
        return self


class LogoutResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    logged_out: bool = True


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ensure_user_auth_enabled(settings: WebSettings) -> None:
    """404 when user auth is disabled — the route effectively does not exist."""
    if not settings.user_auth_enabled:
        # Genel 404: özelliğin var olduğu fakat kapalı olduğu ilan edilmesin.
        raise HTTPException(status_code=404, detail="Bulunamadı")


def _ensure_jwt_config(settings: WebSettings) -> JwtConfig:
    """503 (safe) when the JWT secret is missing/weak or the algorithm is not allowed."""
    try:
        return resolve_jwt_config(settings)
    except AuthConfigError as exc:
        log.error("auth-misconfigured: %s", exc)
        raise AuthUnavailableError(
            "Kimlik doğrulama geçici olarak kullanılamıyor."
        ) from exc


def _denylist(request: Request) -> TokenDenylist:
    return request.app.state.token_denylist


def _set_auth_cookies(
    response: Response, settings: WebSettings, *, refresh_token: str, csrf_token: str
) -> None:
    refresh_max_age = settings.refresh_token_ttl_days * 24 * 3600
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=refresh_token,
        max_age=refresh_max_age,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
        path=settings.refresh_cookie_path,
    )
    # CSRF cookie is intentionally readable by JS (double-submit pattern).
    # It must be site-wide: browsers only expose a cookie to document.cookie
    # when its path matches the *page* URL (e.g. /analyze), so the narrow
    # refresh-cookie path would hide it from the SPA.
    _delete_legacy_csrf_cookie(response, settings)
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        max_age=refresh_max_age,
        httponly=False,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
        path=settings.csrf_cookie_path,
    )


def _delete_legacy_csrf_cookie(response: Response, settings: WebSettings) -> None:
    """Drop a CSRF cookie left at the old (refresh) path by earlier versions,
    so a browser never holds two same-named CSRF cookies."""
    if settings.refresh_cookie_path != settings.csrf_cookie_path:
        response.delete_cookie(
            key=settings.csrf_cookie_name,
            path=settings.refresh_cookie_path,
            secure=settings.refresh_cookie_secure,
            samesite=settings.refresh_cookie_samesite,
        )


def _clear_auth_cookies(response: Response, settings: WebSettings) -> None:
    response.delete_cookie(
        key=settings.refresh_cookie_name,
        path=settings.refresh_cookie_path,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
    )
    response.delete_cookie(
        key=settings.csrf_cookie_name,
        path=settings.csrf_cookie_path,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
    )
    _delete_legacy_csrf_cookie(response, settings)


def _issue_tokens(
    request: Request,
    response: Response,
    settings: WebSettings,
    config: JwtConfig,
    user: AuthenticatedUser,
    family: Optional[str] = None,
    *,
    mfa: bool = False,
) -> TokenResponse:
    username, role = user.username, user.role
    # One family per login; rotations carry it on (see /refresh reuse check).
    family = family or uuid.uuid4().hex
    # Both tokens name the credential they were issued for, so a changed
    # password (or username) ends the session at its next use.
    credential = fingerprint_for(settings, username, config.secret, account_store(request))
    if credential is None:
        raise AuthRequiredError("Geçersiz kullanıcı adı veya şifre.")
    access_token, _ = create_access_token(
        subject=username,
        role=role,
        secret=config.secret,
        algorithm=config.algorithm,
        ttl_minutes=settings.access_token_ttl_minutes,
        credential=credential,
        family=family,
        mfa=mfa,
    )
    refresh_token, _ = create_refresh_token(
        subject=username,
        role=role,
        secret=config.secret,
        algorithm=config.algorithm,
        ttl_days=settings.refresh_token_ttl_days,
        credential=credential,
        family=family,
        mfa=mfa,
    )
    csrf_token = create_csrf_token()
    _set_auth_cookies(
        response, settings, refresh_token=refresh_token, csrf_token=csrf_token
    )
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=settings.access_token_ttl_minutes * 60,
        user=UserInfo.of(user, settings),
    )


def _signed_in(
    request: Request, response: Response, settings: WebSettings, config: JwtConfig,
    user: AuthenticatedUser,
) -> None:
    """After a *completed* sign-in only (second factor included): not for a
    refresh, nor for the fresh tokens of a password change."""
    remember_device(response, settings, config.secret, (user.username, user.email))
    store = account_store(request)
    if store is None or user.account_id is None:
        return  # the env bootstrap admin has no stored account
    try:
        store.record_login(user.account_id)
    except AccountStoreUnavailable:
        # Display information: not worth refusing a valid sign-in for.
        log.warning("last-login-not-recorded user_id=%s", user.account_id)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.post(
    "/login", response_model=Union[TokenResponse, MfaChallengeResponse],
    response_model_exclude_none=True, summary="Kullanıcı girişi",
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: WebSettings = Depends(get_settings),
) -> Union[TokenResponse, MfaChallengeResponse]:
    _ensure_user_auth_enabled(settings)
    config = _ensure_jwt_config(settings)

    # Per-account throttle, before the (Argon2) password check.
    limited = charge_login_account(
        request, payload.username,
        known_device=known_device(request, config.secret, payload.username),
    )
    if limited is not None:
        return limited

    # ``username`` alanı kullanıcı adı veya (kayıtlı hesaplar için) e-posta olabilir.
    try:
        user = authenticate_user(
            settings, account_store(request), payload.username, payload.password
        )
    except EmailNotVerified as exc:
        # Yalnızca parola doğruysa ulaşılır.
        raise EmailNotVerifiedError(
            "E-posta adresiniz henüz doğrulanmadı. Gelen kutunuzdaki kodu kullanın."
        ) from exc
    except AccountStoreUnavailable as exc:
        raise AuthUnavailableError(
            "Kimlik doğrulama geçici olarak kullanılamıyor."
        ) from exc
    if user is None:
        # Tekdüze, genel mesaj — hangi alanın hatalı olduğu asla açığa çıkarılmaz.
        raise AuthRequiredError("Geçersiz kullanıcı adı veya şifre.")

    if user.mfa_enabled:
        # The password is not enough: no session, no cookie — only a
        # short-lived proof of this step for /auth/login/mfa.
        credential = fingerprint_for(settings, user.username, config.secret, account_store(request))
        if credential is None:
            raise AuthRequiredError("Geçersiz kullanıcı adı veya şifre.")
        mfa_token, _ = create_mfa_token(
            subject=user.username, role=user.role, secret=config.secret,
            algorithm=config.algorithm, credential=credential,
        )
        return MfaChallengeResponse(
            mfa_token=mfa_token, expires_in=int(MFA_TOKEN_TTL.total_seconds())
        )

    tokens = _issue_tokens(request, response, settings, config, user)
    _signed_in(request, response, settings, config, user)
    return tokens


_MFA_FAILED = "Doğrulama kodu geçersiz veya süresi dolmuş. Yeniden giriş yapın."


@router.post(
    "/login/mfa", response_model=TokenResponse, response_model_exclude_none=True,
    summary="İki aşamalı girişi tamamla",
)
def login_mfa(
    payload: MfaLoginRequest,
    request: Request,
    response: Response,
    settings: WebSettings = Depends(get_settings),
) -> TokenResponse:
    _ensure_user_auth_enabled(settings)
    config = _ensure_jwt_config(settings)
    try:
        decoded = decode_token(
            payload.mfa_token, secret=config.secret, algorithm=config.algorithm,
            expected_type=MFA_TOKEN_TYPE,
        )
    except TokenError as exc:
        raise AuthRequiredError(_MFA_FAILED) from exc
    # The account as it is now: a password change since the first step (the
    # credential fingerprint) or a removed second factor voids the token.
    user = account_for_token(settings, decoded, account_store(request))
    if user is None or not user.mfa_enabled:
        raise AuthRequiredError(_MFA_FAILED)
    try:
        # Already completed with this token? (checked first, claimed only
        # after a valid proof, so a typo does not cost the password step).
        if _denylist(request).is_revoked(decoded.jti):
            raise AuthRequiredError(_MFA_FAILED)
        ok = verify_second_factor(
            settings, request, user, code=payload.code, recovery_code=payload.recovery_code,
        )
        if not ok:
            log.warning("mfa-login-failed rid=%s", getattr(request.state, "request_id", None))
            raise AuthRequiredError(_MFA_FAILED)
        remaining = max(1, int((decoded.expires_at - datetime.now(timezone.utc)).total_seconds()))
        if not _denylist(request).consume(decoded.jti, remaining):
            raise AuthRequiredError(_MFA_FAILED)
    except TokenStoreUnavailable as exc:
        raise AuthUnavailableError("Kimlik doğrulama geçici olarak kullanılamıyor.") from exc
    except AccountStoreUnavailable as exc:
        raise AuthUnavailableError("Kimlik doğrulama geçici olarak kullanılamıyor.") from exc
    tokens = _issue_tokens(request, response, settings, config, user, mfa=True)
    _signed_in(request, response, settings, config, user)
    return tokens


@router.post(
    "/refresh", response_model=TokenResponse, response_model_exclude_none=True,
    summary="Erişim token'ını yenile",
)
def refresh(
    request: Request,
    response: Response,
    settings: WebSettings = Depends(get_settings),
) -> TokenResponse:
    _ensure_user_auth_enabled(settings)
    config = _ensure_jwt_config(settings)

    refresh_cookie = request.cookies.get(settings.refresh_cookie_name)
    if not refresh_cookie:
        raise AuthRequiredError("Yenileme token'ı sunulmadı.")

    # CSRF: header must match the CSRF cookie (double-submit).
    csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
    csrf_header = request.headers.get("X-CSRF-Token")
    if not verify_csrf(csrf_cookie, csrf_header):
        raise AuthForbiddenError("CSRF doğrulaması başarısız oldu.")

    try:
        decoded = decode_token(
            refresh_cookie,
            secret=config.secret,
            algorithm=config.algorithm,
            expected_type=REFRESH_TOKEN_TYPE,
        )
    except TokenError as exc:
        raise AuthRequiredError("Yenileme token'ı geçersiz veya süresi dolmuş.") from exc

    # Re-read the account: role changes / removal apply at the next refresh
    # rather than being copied forward from the token indefinitely, and a
    # changed password ends the session (credential fingerprint mismatch).
    account = account_for_token(settings, decoded, account_store(request))
    if account is None:
        raise AuthRequiredError("Yenileme token'ı geçersiz veya süresi dolmuş.")

    # Single-use rotation: atomically claim this jti. Only the first
    # presentation succeeds; any replay (stolen cookie, concurrent race,
    # already-logged-out token) is rejected. Fail closed if the store is down.
    remaining = max(
        1, int((decoded.expires_at - datetime.now(timezone.utc)).total_seconds())
    )
    try:
        first_use = _denylist(request).consume(decoded.jti, remaining)
    except TokenStoreUnavailable as exc:
        log.error("refresh-denied: revocation store unavailable")
        raise AuthUnavailableError(
            "Kimlik doğrulama geçici olarak kullanılamıyor."
        ) from exc
    if not first_use:
        # Two parties hold this chain (stolen or replayed cookie) and we
        # cannot tell which is legitimate: end the whole family, so the
        # other holder's refresh and access tokens stop working too.
        if decoded.family:
            _denylist(request).revoke(
                family_key(decoded.family), settings.refresh_token_ttl_days * 24 * 3600
            )
        log.warning(
            "refresh-token-reuse-rejected rid=%s family_revoked=%s",
            getattr(request.state, "request_id", None),
            bool(decoded.family),
        )
        raise AuthRequiredError("Yenileme token'ı iptal edilmiş.")

    # A family ended by a detected reuse (or logout) refreshes nothing. Checked
    # after the claim, so an unreachable store answers 503 above, not 401.
    if decoded.family and _denylist(request).is_revoked(family_key(decoded.family)):
        raise AuthRequiredError("Yenileme token'ı iptal edilmiş.")

    # The session keeps whether it passed a second factor.
    return _issue_tokens(
        request, response, settings, config, account, decoded.family, mfa=decoded.mfa
    )


@router.post("/logout", response_model=LogoutResponse, summary="Kullanıcı çıkışı")
def logout(
    request: Request,
    response: Response,
    settings: WebSettings = Depends(get_settings),
) -> LogoutResponse:
    _ensure_user_auth_enabled(settings)

    # Logout is best-effort: we always clear cookies, even if the refresh
    # token is unparseable. CSRF is still enforced so an attacker cannot
    # force-logout a victim.
    csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
    csrf_header = request.headers.get("X-CSRF-Token")
    if not verify_csrf(csrf_cookie, csrf_header):
        raise AuthForbiddenError("CSRF doğrulaması başarısız oldu.")

    refresh_cookie = request.cookies.get(settings.refresh_cookie_name)
    try:
        config = resolve_jwt_config(settings)
    except AuthConfigError:
        # Misconfigured: no token minted under this config can be trusted, so
        # there is nothing meaningful to revoke. Still clear the cookies.
        config = None
    if refresh_cookie and config is not None:
        try:
            decoded = decode_token(
                refresh_cookie,
                secret=config.secret,
                algorithm=config.algorithm,
                expected_type=REFRESH_TOKEN_TYPE,
            )
            ttl = settings.refresh_token_ttl_days * 24 * 3600
            _denylist(request).revoke(decoded.jti, ttl)
            # The whole session ends: earlier access tokens of it included.
            if decoded.family:
                _denylist(request).revoke(family_key(decoded.family), ttl)
        except TokenError:
            # Already invalid — nothing to revoke. Still clear the cookie.
            pass

    # The access token this session used ends now too, not when it expires.
    # Only a token the caller presents (and so already holds) is revoked.
    access = decode_access_from_request(request, settings)
    if access is not None:
        remaining = int((access.expires_at - datetime.now(timezone.utc)).total_seconds())
        if remaining > 0:
            _denylist(request).revoke(access.jti, remaining + 1)
        if access.family:
            _denylist(request).revoke(
                family_key(access.family), settings.refresh_token_ttl_days * 24 * 3600
            )

    _clear_auth_cookies(response, settings)
    return LogoutResponse(logged_out=True)


@router.get(
    "/me", response_model=UserInfo, response_model_exclude_none=True,
    summary="Mevcut doğrulanmış kullanıcı",
)
def me(
    request: Request,
    settings: WebSettings = Depends(get_settings),
) -> UserInfo:
    _ensure_user_auth_enabled(settings)
    user = require_user(request, settings)
    return UserInfo.of(user, settings)
