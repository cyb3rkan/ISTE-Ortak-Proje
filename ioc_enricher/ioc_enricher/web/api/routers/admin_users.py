"""
Yönetici kullanıcı yönetimi uç noktaları.

Sözleşme: ``docs/tr/security/accounts-api-contract.md``. Rotalar (tümü
``{api_prefix}/admin/users`` altında, yalnızca ``admin`` rolündeki kullanıcı
JWT'si ile):

- ``GET  /admin/users``                         — kayıtlı hesapları listeler.
- ``POST /admin/users/{id}/role``               — rol atar (``user`` | ``analyst`` | ``admin``).
- ``POST /admin/users/{id}/role-request``       — bekleyen SOC talebini onaylar / reddeder.
- ``POST /admin/users/{id}/status``             — hesabı etkinleştirir / pasifleştirir.
- ``DELETE /admin/users/{id}``                   — hesabı siler (yalnızca system;
  ``release_username=true`` kullanıcı adını hemen serbest bırakır).
- ``POST /admin/users/{id}/sessions/revoke``    — hesabın tüm oturumlarını kapatır.
- ``POST /admin/users/{id}/password-reset``     — parola sıfırlama e-postası gönderir.
- ``POST /admin/users/{id}/mfa/reset``          — ikinci adımı kaldırır, sahibine haber verir.

İki yönetici seviyesi vardır: ``system`` (env tabanlı bootstrap admin) ve
``manager`` (veritabanındaki ``admin`` hesapları).

Yetki kuralları (sunucu tarafında zorlanır):

- Yönetici kendi hesabını değiştiremez (``self-action-forbidden``).
- ``manager`` yalnızca ``user`` / ``analyst`` hesaplarını yönetir: SOC talebi,
  bu iki rol arasında değişim, durum, oturum, parola ve MFA sıfırlama. Admin
  hesabına dokunamaz, ``admin`` rolü veremez (``admin-protected``).
- ``system`` bir hesabı admin yapar, admin'i geri döndürür ve aynı hesap
  işlemlerini yalnızca admin hesaplarında yapar; ``user`` / ``analyst``
  hesaplarında ``manager-admin-required`` alır. Silme her hesapta ona aittir.
- Rol ve durum değişiklikleri mevcut oturumlara hemen yansır: her istek hesabın
  güncel rolünü / durumunu okur.

Her değişiklik, değişiklikle aynı transaction'da kalıcı denetim kaydına
(``GET /admin/audit``) ve bir log satırına yazılır (aktör, hedef kimliği,
işlem, kısa ayrıntı); e-posta, parola, kod veya token yazılmaz.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import List, Literal, Optional, Tuple, Union

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ....web.settings import WebSettings
from ..deps import get_settings
from ..middleware.rate_limit import too_many_requests
from ..security.account_store import (
    PURPOSE_PASSWORD_RESET,
    STORED_ROLES,
    AccountRecord,
    AccountStore,
    AccountStoreUnavailable,
    AuditEntry,
    CodeThrottled,
)
from ..security.auth import (
    AdminProtectedError,
    AuthForbiddenError,
    AuthUnavailableError,
    EmailNotConfiguredError,
    ManagerAdminRequiredError,
    MfaStateError,
    NoPendingRequestError,
    PasswordResetNotAllowedError,
    SelfActionForbiddenError,
)
from ..security.user_auth import (
    ROLE_ADMIN,
    AuthenticatedUser,
    account_store,
    is_reserved_username,
    is_system_admin,
    require_admin_user,
    require_manager_admin,
    require_system_admin,
)
from .accounts import (
    CODE_RESEND_COOLDOWN_SECONDS,
    EmailDelivery,
    _code_hash,
    _code_key,
    _code_ttl_minutes,
    _deliver,
    _delivery,
    _mailer,
    _new_code,
    _queue_code,
)

log = logging.getLogger("ioc_enricher.web.auth")

router = APIRouter(tags=["admin"], prefix="/admin/users")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AdminUser(_Strict):
    id: int
    username: str
    email: str
    role: str
    email_verified: bool
    is_active: bool
    # Pending SOC request ("analyst") or null.
    requested_role: Optional[str]
    created_at: str
    # An enabled second factor (nothing about its secret or recovery codes).
    mfa_enabled: bool
    # Last completed sign-in, or null.
    last_login_at: Optional[str]


class AdminUserList(_Strict):
    users: List[AdminUser]


class RoleUpdate(_Strict):
    role: Literal["user", "analyst", "admin"]


class RoleRequestDecision(_Strict):
    decision: Literal["approve", "reject"]


REASON_MAX = 120
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


class StatusUpdate(_Strict):
    is_active: bool
    # One line for the audit record; blank counts as absent.
    reason: Optional[str] = Field(None, max_length=REASON_MAX)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if _CONTROL_RE.search(value):
            raise ValueError("neden tek satır olmalıdır")
        return value.strip() or None


class SessionsRevoked(_Strict):
    revoked: bool = True
    id: int


class PasswordResetSent(_Strict):
    status: Literal["accepted"] = "accepted"
    id: int


class MfaReset(_Strict):
    mfa_reset: bool = True
    id: int
    # "not_configured": the owner could not be told by e-mail.
    email_delivery: EmailDelivery


class Deleted(_Strict):
    deleted: bool = True
    id: int


def _utc(at: int) -> str:
    return datetime.fromtimestamp(at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _view(record: AccountRecord) -> AdminUser:
    return AdminUser(
        id=record.id,
        username=record.username,
        email=record.email,
        role=record.role,
        email_verified=record.email_verified,
        is_active=record.is_active,
        requested_role=record.requested_role,
        created_at=_utc(record.created_at),
        mfa_enabled=record.mfa_enabled,
        last_login_at=None if record.last_login_at is None else _utc(record.last_login_at),
    )


def _admin_actor(
    request: Request, settings: WebSettings = Depends(get_settings)
) -> AuthenticatedUser:
    """404 when user auth is off (the routes do not exist); otherwise an
    admin user JWT is required (401 / 403)."""
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    return require_admin_user(request, settings)


def _system_actor(
    request: Request, settings: WebSettings = Depends(get_settings)
) -> AuthenticatedUser:
    """Like :func:`_admin_actor`, for the bootstrap ("system") admin only."""
    actor = _admin_actor(request, settings)
    require_system_admin(settings, actor)
    return actor


def _manager_actor(
    request: Request, settings: WebSettings = Depends(get_settings)
) -> AuthenticatedUser:
    """Like :func:`_admin_actor`, for stored admins ("manager") only."""
    actor = _admin_actor(request, settings)
    require_manager_admin(settings, actor)
    return actor


def _store(request: Request) -> AccountStore:
    store = account_store(request)
    if store is None:
        log.error("account-store-unavailable: no accounts database is configured")
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    return store


def _target(store: AccountStore, user_id: int) -> AccountRecord:
    record = store.get_by_id(user_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı.")
    return record


_MEMBER_ROLES = tuple(role for role in STORED_ROLES if role != ROLE_ADMIN)


def _target_roles(
    settings: WebSettings, actor: AuthenticatedUser, new_role: Optional[str] = None
) -> Tuple[str, ...]:
    """The roles of the accounts *actor* may change: managers user / analyst
    accounts, the system admin admin accounts — and any account, to make it
    an admin (*new_role*)."""
    if not is_system_admin(settings, actor):
        return _MEMBER_ROLES
    return STORED_ROLES if new_role == ROLE_ADMIN else (ROLE_ADMIN,)


def _not_self(actor: AuthenticatedUser, target: AccountRecord) -> None:
    if target.username == actor.username:
        raise SelfActionForbiddenError("Kendi hesabınızı buradan değiştiremezsiniz.")


def _guard(
    settings: WebSettings,
    actor: AuthenticatedUser,
    target: AccountRecord,
    *,
    new_role: Optional[str] = None,
) -> None:
    _not_self(actor, target)
    allowed = target.role in _target_roles(settings, actor, new_role)
    if is_system_admin(settings, actor):
        if not allowed:
            raise ManagerAdminRequiredError(
                "Kullanıcı ve SOC analisti hesaplarını yalnızca Yönetici hesapları "
                "yönetir; Sistem Yöneticisi bu işlemi yapamaz."
            )
    elif not allowed or new_role == ROLE_ADMIN:
        raise AdminProtectedError(
            "Yönetici hesaplarını yalnızca Sistem Yöneticisi değiştirebilir."
        )


def _guards(
    settings: WebSettings, actor: AuthenticatedUser, new_role: Optional[str] = None
) -> dict:
    """The same rules as :func:`_guard`, enforced inside the UPDATE itself so a
    concurrent change between the check and the write cannot slip through. A
    stored admin must also still be an active admin at that moment."""
    return {
        "target_roles": _target_roles(settings, actor, new_role),
        "not_username": actor.username,
        "actor_id": actor.account_id,
    }


def _still_admin(store: AccountStore, actor: AuthenticatedUser) -> None:
    """403 when the acting stored admin was demoted, disabled or deleted
    while the request ran."""
    if actor.account_id is None:
        return
    record = store.get_by_id(actor.account_id)
    if record is None or record.role != ROLE_ADMIN or not record.is_active:
        raise AuthForbiddenError("Administrator privileges are required.")


def _refused(
    store: AccountStore, settings: WebSettings, actor: AuthenticatedUser, user_id: int,
    *, pending_required: bool = False, new_role: Optional[str] = None,
) -> None:
    """An atomic update matched no row: re-read and raise the reason."""
    _still_admin(store, actor)
    current = _target(store, user_id)  # 404 if it disappeared
    _guard(settings, actor, current, new_role=new_role)
    if pending_required and not current.requested_role:
        raise NoPendingRequestError("Bu hesap için bekleyen bir rol talebi yok.")
    raise HTTPException(status_code=409, detail="Hesap bu sırada değişti; yeniden deneyin.")


def _entry(actor: AuthenticatedUser, action: str, detail: Optional[str]) -> AuditEntry:
    """The persistent audit record of a change (written with the change)."""
    return AuditEntry(
        actor=actor.username, actor_account_id=actor.account_id, action=action, detail=detail
    )


def _audit(request: Request, actor: AuthenticatedUser, target: AccountRecord, action: str) -> None:
    log.info(
        "account-admin-change rid=%s actor=%s target_id=%s %s",
        getattr(request.state, "request_id", None), actor.username, target.id, action,
    )


def _activity(active: bool) -> str:
    return "active" if active else "inactive"


def _unavailable(exc: AccountStoreUnavailable) -> AuthUnavailableError:
    return AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")


UserId = Path(..., ge=1, le=2**63 - 1)


@router.get("", response_model=AdminUserList, summary="Kayıtlı hesapları listele")
def list_users(
    request: Request,
    actor: AuthenticatedUser = Depends(_admin_actor),
) -> AdminUserList:
    try:
        records = _store(request).list_users()
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AdminUserList(users=[_view(r) for r in records])


@router.post("/{user_id}/role", response_model=AdminUser, summary="Rol ata")
def set_role(
    payload: RoleUpdate,
    request: Request,
    user_id: int = UserId,
    actor: AuthenticatedUser = Depends(_admin_actor),
    settings: WebSettings = Depends(get_settings),
) -> AdminUser:
    store = _store(request)
    try:
        target = _target(store, user_id)
        _guard(settings, actor, target, new_role=payload.role)
        updated = store.set_role(
            target.id, payload.role, **_guards(settings, actor, payload.role),
            audit=_entry(actor, "role", f"{target.role}->{payload.role}"),
        )
        if updated is None:
            _refused(store, settings, actor, user_id, new_role=payload.role)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    _audit(request, actor, updated, f"role={payload.role}")
    return _view(updated)


@router.post(
    "/{user_id}/role-request", response_model=AdminUser,
    summary="SOC talebini onayla veya reddet",
)
def decide_role_request(
    payload: RoleRequestDecision,
    request: Request,
    user_id: int = UserId,
    actor: AuthenticatedUser = Depends(_manager_actor),
    settings: WebSettings = Depends(get_settings),
) -> AdminUser:
    store = _store(request)
    try:
        target = _target(store, user_id)
        _guard(settings, actor, target)
        if not target.requested_role:
            raise NoPendingRequestError("Bu hesap için bekleyen bir rol talebi yok.")
        if payload.decision == "approve":
            updated = store.approve_role_request(
                target.id, **_guards(settings, actor),
                audit=_entry(
                    actor, "role-request", f"approve: {target.role}->{target.requested_role}"
                ),
            )
        else:
            updated = store.clear_role_request(
                target.id, require_pending=True, **_guards(settings, actor),
                audit=_entry(actor, "role-request", "reject"),
            )
        if updated is None:
            _refused(store, settings, actor, user_id, pending_required=True)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    _audit(request, actor, updated, f"role-request={payload.decision} role={updated.role}")
    return _view(updated)


@router.post(
    "/{user_id}/status", response_model=AdminUser, summary="Hesabı etkinleştir / pasifleştir"
)
def set_status(
    payload: StatusUpdate,
    request: Request,
    user_id: int = UserId,
    actor: AuthenticatedUser = Depends(_admin_actor),
    settings: WebSettings = Depends(get_settings),
) -> AdminUser:
    store = _store(request)
    try:
        target = _target(store, user_id)
        _guard(settings, actor, target)
        change = f"{_activity(target.is_active)}->{_activity(payload.is_active)}"
        updated = store.set_active(
            target.id, payload.is_active, **_guards(settings, actor),
            audit=_entry(
                actor, "status",
                f"{change}; reason={payload.reason}" if payload.reason else change,
            ),
        )
        if updated is None:
            _refused(store, settings, actor, user_id)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    _audit(request, actor, updated, f"active={str(payload.is_active).lower()}")
    return _view(updated)


@router.delete("/{user_id}", response_model=Deleted, summary="Hesabı sil")
def delete_user(
    request: Request,
    user_id: int = UserId,
    release_username: bool = Query(
        False, description="Kullanıcı adını 24 saat beklemeden yeniden kullanıma aç"
    ),
    actor: AuthenticatedUser = Depends(_system_actor),
) -> Deleted:
    """Delete an account of any role (its codes, provider keys and MFA go with
    it). For the system administrator only; the username is held for a day so
    nobody can take it over at once, unless ``release_username`` is set."""
    store = _store(request)
    try:
        target = _target(store, user_id)
        _not_self(actor, target)
        deleted = store.delete_user(
            target.id, not_username=actor.username, release_username=release_username,
            audit=_entry(actor, "delete", None),  # the store adds name and role
        )
        if deleted is None:
            _target(store, user_id)  # 404: deleted by another request
            raise HTTPException(
                status_code=409, detail="Hesap bu sırada değişti; yeniden deneyin."
            )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    _audit(
        request, actor, deleted,
        "deleted username_released=true" if release_username else "deleted",
    )
    return Deleted(id=deleted.id)


@router.post(
    "/{user_id}/sessions/revoke", response_model=SessionsRevoked,
    summary="Hesabın tüm oturumlarını kapat",
)
def revoke_sessions(
    request: Request,
    user_id: int = UserId,
    actor: AuthenticatedUser = Depends(_admin_actor),
    settings: WebSettings = Depends(get_settings),
) -> SessionsRevoked:
    store = _store(request)
    try:
        target = _target(store, user_id)
        _guard(settings, actor, target)
        updated = store.admin_revoke_sessions(
            target.id, **_guards(settings, actor), audit=_entry(actor, "sessions-revoke", None)
        )
        if updated is None:
            _refused(store, settings, actor, user_id)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    _audit(request, actor, updated, "sessions-revoked")
    return SessionsRevoked(id=updated.id)


def _check_reset_allowed(settings: WebSettings, target: AccountRecord) -> None:
    if not target.is_active:
        raise PasswordResetNotAllowedError(
            "Hesap pasif: parola sıfırlama e-postası gönderilmedi. Önce hesabı etkinleştirin."
        )
    if not target.email_verified:
        raise PasswordResetNotAllowedError(
            "Hesabın e-posta adresi doğrulanmamış: parola sıfırlama e-postası gönderilmedi."
        )
    if is_reserved_username(settings, target.username):
        raise PasswordResetNotAllowedError("Bu hesap için parola sıfırlanamaz.")


@router.post(
    "/{user_id}/password-reset", status_code=202, response_model=PasswordResetSent,
    summary="Parola sıfırlama e-postası gönder",
)
def send_password_reset(
    request: Request,
    background: BackgroundTasks,
    user_id: int = UserId,
    actor: AuthenticatedUser = Depends(_admin_actor),
    settings: WebSettings = Depends(get_settings),
) -> Union[PasswordResetSent, JSONResponse]:
    """The same mail as "forgot password", with the same per-account limits.
    The code goes only into that mail: never the response, log or audit."""
    store, mailer = _store(request), _mailer(request)
    key = _code_key(settings)
    code = _new_code()
    try:
        target = _target(store, user_id)
        _guard(settings, actor, target)
        _check_reset_allowed(settings, target)
        if not mailer.configured:
            raise EmailNotConfiguredError(
                "E-posta gönderimi yapılandırılmamış; parola sıfırlama e-postası gönderilemedi."
            )
        updated = store.admin_issue_reset_code(
            target.id, _code_hash(key, PURPOSE_PASSWORD_RESET, target.id, code),
            ttl_seconds=_code_ttl_minutes(settings, PURPOSE_PASSWORD_RESET) * 60,
            cooldown_seconds=CODE_RESEND_COOLDOWN_SECONDS,
            **_guards(settings, actor), audit=_entry(actor, "password-reset-email", None),
        )
        if updated is None:
            current = store.get_by_id(user_id)
            if current is not None:
                _guard(settings, actor, current)
                _check_reset_allowed(settings, current)
            _refused(store, settings, actor, user_id)
    except CodeThrottled:
        return too_many_requests(
            request, CODE_RESEND_COOLDOWN_SECONDS,
            "Bu hesaba kısa süre önce kod gönderildi veya günlük kod hakkı doldu; "
            "daha sonra yeniden deneyin.",
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    # To the address the account has now (read in the same transaction).
    _queue_code(background, mailer, settings, updated, PURPOSE_PASSWORD_RESET, code)
    _audit(request, actor, updated, "password-reset-email")
    return PasswordResetSent(id=updated.id)


@router.post(
    "/{user_id}/mfa/reset", response_model=MfaReset,
    summary="İki aşamalı doğrulamayı sıfırla",
)
def reset_mfa(
    request: Request,
    background: BackgroundTasks,
    user_id: int = UserId,
    actor: AuthenticatedUser = Depends(_admin_actor),
    settings: WebSettings = Depends(get_settings),
) -> MfaReset:
    """Remove the second factor and recovery codes, end every session, and
    tell the owner by e-mail (when delivery is configured)."""
    store, mailer = _store(request), _mailer(request)
    try:
        target = _target(store, user_id)
        _guard(settings, actor, target)
        updated = store.admin_reset_mfa(
            target.id, **_guards(settings, actor), audit=_entry(actor, "mfa-reset", None)
        )
        if updated is None:
            current = _target(store, user_id)
            _guard(settings, actor, current)
            _still_admin(store, actor)
            if not current.mfa_enabled:
                raise MfaStateError("Bu hesapta iki aşamalı doğrulama etkin değil.")
            _refused(store, settings, actor, user_id)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if mailer.configured:
        background.add_task(
            _deliver, mailer, "mfa_reset", updated.email,
            "IOC Enricher — iki aşamalı doğrulama kaldırıldı",
            f"Merhaba {updated.username},\n\n"
            "Bir yönetici hesabınızdaki iki aşamalı doğrulamayı sıfırladı. Kurtarma "
            "kodlarınız geçersiz oldu ve tüm oturumlarınız kapatıldı.\n"
            "Parolanızla giriş yapıp iki aşamalı doğrulamayı yeniden kurun. Bu işlemi "
            "siz istemediyseniz parolanızı değiştirin ve yöneticinize başvurun.\n",
        )
    _audit(request, actor, updated, "mfa-reset")
    return MfaReset(id=updated.id, email_delivery=_delivery(mailer))
