"""
Hesap sahibinin kendi hesabını yönetmesi (``{api_prefix}/me``).

- ``POST   /me/password``         — mevcut parolayla yeni parola. Diğer tüm
  oturumlar düşer; bu cihaz yeni token alır (yeni oturum ailesi).
- ``POST   /me/email``            — mevcut parolayla yeni e-posta isteği. Kod
  YENİ adrese gider; adres ancak ``/me/email/confirm`` ile değişir. Adres
  başka bir hesaptaysa yanıt aynıdır (202) ve hiçbir e-posta gönderilmez.
- ``POST   /me/email/confirm``    — koddan sonra adres değişir; eski adrese
  kod içermeyen bir bilgilendirme gider.
- ``POST   /me/sessions/revoke``  — "tüm cihazlardan çık" (bu cihaz dahil).
- ``DELETE /me``                  — mevcut parolayla hesabı siler. Yönetici
  hesabı kendini silemez; kullanıcı adı bir gün rezerve kalır.

Tümü kayıtlı (veritabanındaki) bir hesap ve geçerli access token ister; env
başlangıç yöneticisi 403 ``stored-account-required`` alır. Parola, kod veya
e-posta adresi loglanmaz.
"""
from __future__ import annotations

import logging
from typing import Literal, Union

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security.account_store import (
    PURPOSE_EMAIL_VERIFICATION,
    AccountRecord,
    AccountStore,
    AccountStoreUnavailable,
    AuditEntry,
)
from ..security.auth import (
    AdminProtectedError,
    AuthUnavailableError,
    CurrentPasswordInvalidError,
    InvalidCodeError,
    RoleRequestNotAllowedError,
    StoredAccountRequiredError,
)
from ..security.password import hash_password, verify_password
from ..security.user_auth import (
    AuthenticatedUser,
    account_store,
    current_account,
    require_user,
    resolve_jwt_config,
)
from .accounts import (
    CODE_DIGITS,
    CODE_MAX_ATTEMPTS,
    CODE_RESEND_COOLDOWN_SECONDS,
    PASSWORD_MAX_LENGTH,
    PASSWORD_MIN_LENGTH,
    _check_password,
    _code_hash,
    _code_key,
    _CODE_RE,
    _deliver,
    _local_part,
    _new_code,
    _normalize_email,
)
from ..middleware.rate_limit import too_many_requests
from .auth import TokenResponse, _clear_auth_cookies, _issue_tokens

log = logging.getLogger("ioc_enricher.web.auth")

router = APIRouter(tags=["me"], prefix="/me")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChangePasswordRequest(_Strict):
    current_password: str = Field(..., min_length=1, max_length=PASSWORD_MAX_LENGTH)
    new_password: str = Field(..., min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)


class ChangeEmailRequest(_Strict):
    new_email: str = Field(..., min_length=3, max_length=254)
    current_password: str = Field(..., min_length=1, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("new_email")
    @classmethod
    def _email(cls, value: str) -> str:
        return _normalize_email(value)


class ConfirmEmailRequest(_Strict):
    code: str = Field(..., min_length=CODE_DIGITS, max_length=CODE_DIGITS)

    @field_validator("code")
    @classmethod
    def _code(cls, value: str) -> str:
        if not _CODE_RE.fullmatch(value):
            raise ValueError(f"kod {CODE_DIGITS} haneli bir sayı olmalıdır")
        return value


class PasswordConfirmation(_Strict):
    current_password: str = Field(..., min_length=1, max_length=PASSWORD_MAX_LENGTH)


class AcceptedResponse(_Strict):
    status: Literal["accepted"] = "accepted"


class DoneResponse(_Strict):
    done: bool = True


class RoleRequest(_Strict):
    # Only the SOC role can be asked for; "admin" is never requestable.
    role: Literal["analyst"]


class RoleRequestStatus(_Strict):
    role: str
    requested_role: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _store(request: Request) -> AccountStore:
    store = account_store(request)
    if store is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    return store


def _own_record(request: Request, user: AuthenticatedUser) -> tuple[AccountStore, AccountRecord]:
    if user.account_id is None:
        raise StoredAccountRequiredError(
            "Bu hesap sunucu ortam değişkenleriyle yönetiliyor; buradan değiştirilemez."
        )
    store = _store(request)
    try:
        record = store.get_by_id(user.account_id)
    except AccountStoreUnavailable as exc:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.") from exc
    if record is None:
        raise StoredAccountRequiredError("Hesap bulunamadı.")
    return store, record


def _check_current(record: AccountRecord, password: str) -> None:
    if not verify_password(password, record.password_hash):
        raise CurrentPasswordInvalidError("Mevcut parola hatalı.")


def _email_change_hash(settings: WebSettings, user_id: int, code: str, address: str) -> str:
    """Digest of an e-mail change code, bound to the address it was sent to:
    the code proves control of *that* address only (a later switch of the
    pending address voids it), and it can never pass as a registration
    verification code although it shares that purpose and allowance."""
    return _code_hash(
        _code_key(settings), PURPOSE_EMAIL_VERIFICATION, user_id, f"{code}:email-change:{address}"
    )


def _unavailable(exc: AccountStoreUnavailable) -> AuthUnavailableError:
    return AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.post(
    "/password", response_model=TokenResponse, response_model_exclude_none=True,
    summary="Parolamı değiştir",
)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    settings: WebSettings = Depends(get_settings),
    user: AuthenticatedUser = Depends(require_user),
) -> TokenResponse:
    store, record = _own_record(request, user)
    _check_current(record, payload.current_password)
    try:
        _check_password(payload.new_password, record.username, _local_part(record.email))
    except ValueError as exc:
        from fastapi.exceptions import RequestValidationError

        raise RequestValidationError([{
            "loc": ("body", "new_password"), "msg": str(exc), "type": "value_error",
        }]) from exc
    try:
        changed = store.change_password(
            record.id, record.password_hash, hash_password(payload.new_password)
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if not changed:
        raise CurrentPasswordInvalidError("Parola bu sırada değişti; yeniden deneyin.")
    log.info("account-password-changed user_id=%s", record.id)
    # The new hash changes the credential fingerprint: every earlier token
    # (this device's too) is refused. This device continues on fresh tokens
    # that keep its second factor (a session that passed MFA still has).
    fresh = current_account(settings, record.username, store)
    if fresh is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    return _issue_tokens(
        request, response, settings, resolve_jwt_config(settings), fresh,
        mfa=user.mfa_authenticated,
    )


@router.post(
    "/email", status_code=202, response_model=AcceptedResponse, summary="E-postamı değiştir",
)
def change_email(
    payload: ChangeEmailRequest,
    request: Request,
    background: BackgroundTasks,
    settings: WebSettings = Depends(get_settings),
    user: AuthenticatedUser = Depends(require_user),
) -> Union[AcceptedResponse, JSONResponse]:
    store, record = _own_record(request, user)
    _check_current(record, payload.current_password)
    mailer = request.app.state.mailer
    if not mailer.configured:
        raise AuthUnavailableError(
            "Sunucuda e-posta gönderimi yapılandırılmamış; e-posta adresi değiştirilemiyor."
        )
    if payload.new_email == record.email:
        return AcceptedResponse()
    try:
        # Taken by another account: nothing is sent, but a code is still
        # issued (and never mailed) so the cooldown/allowance answer below is
        # the same as for a free address — the 202/429 split must not tell
        # whether the address is registered.
        available = store.set_pending_email(record.id, payload.new_email)
        code = _new_code()
        issued = store.issue_code(
            record.id, PURPOSE_EMAIL_VERIFICATION,
            _email_change_hash(settings, record.id, code, payload.new_email),
            ttl_seconds=settings.email_verification_ttl_minutes * 60,
            cooldown_seconds=CODE_RESEND_COOLDOWN_SECONDS,
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if not issued:
        # A code went out within the cooldown, or the daily allowance is
        # used up: say so instead of a 202 that implies a code is on its way.
        # Decided before the address check, so nothing about others leaks.
        return too_many_requests(
            request, CODE_RESEND_COOLDOWN_SECONDS,
            "Kısa süre önce bir kod gönderildi veya günlük kod sınırına ulaşıldı. "
            "Biraz bekleyip tekrar deneyin.",
        )
    if not available:
        return AcceptedResponse()
    if issued:
        body = (
            f"Merhaba {record.username},\n\n"
            "IOC Enricher hesabınızın e-posta adresini bu adresle değiştirmek için "
            f"bu kodu kullanın:\n\n    {code}\n\n"
            f"Kod {settings.email_verification_ttl_minutes} dakika geçerlidir ve yalnızca "
            "bir kez kullanılabilir.\nBu isteği siz yapmadıysanız bu e-postayı yok sayın.\n"
        )
        background.add_task(
            _deliver, mailer, "email_change", payload.new_email,
            "IOC Enricher — e-posta değişikliği kodu", body,
        )
    return AcceptedResponse()


@router.post("/email/confirm", response_model=DoneResponse, summary="E-posta değişikliğini onayla")
def confirm_email(
    payload: ConfirmEmailRequest,
    request: Request,
    background: BackgroundTasks,
    settings: WebSettings = Depends(get_settings),
    user: AuthenticatedUser = Depends(require_user),
) -> DoneResponse:
    store, record = _own_record(request, user)
    if not record.pending_email:
        raise InvalidCodeError("Kod geçersiz, süresi dolmuş veya kullanılmış.")
    try:
        old = store.confirm_email_change(
            record.id,
            _email_change_hash(settings, record.id, payload.code, record.pending_email),
            max_attempts=CODE_MAX_ATTEMPTS,
            expected_pending=record.pending_email,
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if old is None:
        raise InvalidCodeError("Kod geçersiz, süresi dolmuş veya kullanılmış.")
    log.info("account-email-changed user_id=%s", record.id)
    mailer = request.app.state.mailer
    if mailer.configured:
        background.add_task(
            _deliver, mailer, "email_changed_notice", old,
            "IOC Enricher — e-posta adresiniz değişti",
            f"Merhaba {record.username},\n\nIOC Enricher hesabınızın e-posta adresi "
            "değiştirildi. Bu değişikliği siz yapmadıysanız hemen parolanızı "
            "sıfırlayın ve yöneticinize haber verin.\n",
        )
    return DoneResponse()


@router.post("/role-request", response_model=RoleRequestStatus, summary="SOC rolü talep et")
def request_role(
    payload: RoleRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_user),
) -> RoleRequestStatus:
    """
    An everyday ``user`` asks for the SOC (``analyst``) role. Nothing is
    granted: the request waits for an administrator, like one made at
    registration. Asking again while it is pending changes nothing.
    """
    store, record = _own_record(request, user)
    if record.requested_role == payload.role:
        return RoleRequestStatus(role=record.role, requested_role=record.requested_role)
    if record.role != "user":
        raise RoleRequestNotAllowedError(
            "Rol talebi yalnızca Normal Kullanıcı hesapları için gereklidir."
        )
    try:
        updated = store.request_role(
            record.id, payload.role,
            audit=AuditEntry(
                actor=record.username, actor_account_id=record.id,
                action="role-request-submitted", detail=f"{record.role}->{payload.role}",
            ),
        )
        if updated is None:
            # The account changed meanwhile (decided, role changed, deactivated).
            current = store.get_by_id(record.id)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if updated is None:
        if current is not None and current.requested_role == payload.role:
            return RoleRequestStatus(role=current.role, requested_role=current.requested_role)
        raise RoleRequestNotAllowedError("Hesabınız bu sırada değişti; sayfayı yenileyip tekrar deneyin.")
    log.info("account-role-requested user_id=%s role=%s", record.id, payload.role)
    return RoleRequestStatus(role=updated.role, requested_role=updated.requested_role)


@router.post("/sessions/revoke", response_model=DoneResponse, summary="Tüm cihazlardan çık")
def revoke_sessions(
    request: Request,
    response: Response,
    settings: WebSettings = Depends(get_settings),
    user: AuthenticatedUser = Depends(require_user),
) -> DoneResponse:
    store, record = _own_record(request, user)
    try:
        store.revoke_sessions(record.id)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    log.info("account-sessions-revoked user_id=%s", record.id)
    _clear_auth_cookies(response, settings)
    return DoneResponse()


@router.delete("", response_model=DoneResponse, summary="Hesabımı sil")
def delete_account(
    payload: PasswordConfirmation,
    request: Request,
    response: Response,
    settings: WebSettings = Depends(get_settings),
    user: AuthenticatedUser = Depends(require_user),
) -> DoneResponse:
    store, record = _own_record(request, user)
    _check_current(record, payload.current_password)
    if record.role == "admin":
        raise AdminProtectedError(
            "Yönetici hesabı kendini silemez; önce başlangıç yöneticisi rolünü değiştirmelidir."
        )
    try:
        deleted = store.delete_own_account(
            record.id, record.password_hash,
            audit=AuditEntry(
                actor=record.username, actor_account_id=record.id,
                action="account-self-delete", detail=f"role={record.role}",
            ),
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if not deleted:
        raise CurrentPasswordInvalidError("Hesap bu sırada değişti; yeniden deneyin.")
    log.info("account-deleted-by-owner user_id=%s", record.id)
    _clear_auth_cookies(response, settings)
    return DoneResponse()
