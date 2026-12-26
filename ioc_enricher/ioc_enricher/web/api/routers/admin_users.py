"""
Yönetici kullanıcı yönetimi uç noktaları.

Sözleşme: ``docs/tr/security/accounts-api-contract.md``. Rotalar (tümü
``{api_prefix}/admin/users`` altında, yalnızca ``admin`` rolündeki kullanıcı
JWT'si ile):

- ``GET  /admin/users``                         — kayıtlı hesapları listeler.
- ``POST /admin/users/{id}/role``               — rol atar (``user`` | ``analyst`` | ``admin``).
- ``POST /admin/users/{id}/role-request``       — bekleyen SOC talebini onaylar / reddeder.
- ``POST /admin/users/{id}/status``             — hesabı etkinleştirir / pasifleştirir.
- ``DELETE /admin/users/{id}``                   — hesabı siler (kullanıcı adı 24 saat ayrılır).

Yetki kuralları (sunucu tarafında zorlanır):

- Yönetici kendi hesabını değiştiremez (``self-action-forbidden``).
- Admin hesaplarını değiştirmek ve ``admin`` rolünü vermek yalnızca env tabanlı
  bootstrap admin'e açıktır (``admin-protected``).
- Rol ve durum değişiklikleri mevcut oturumlara hemen yansır: her istek hesabın
  güncel rolünü / durumunu okur.

Her değişiklik, değişiklikle aynı transaction'da kalıcı denetim kaydına
(``GET /admin/audit``) ve bir log satırına yazılır (aktör, hedef kimliği,
işlem, kısa ayrıntı); e-posta, parola, kod veya token yazılmaz.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, ConfigDict

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security.account_store import (
    AccountRecord,
    AccountStore,
    AccountStoreUnavailable,
    AuditEntry,
)
from ..security.auth import (
    AdminProtectedError,
    AuthUnavailableError,
    NoPendingRequestError,
    SelfActionForbiddenError,
)
from ..security.user_auth import (
    ROLE_ADMIN,
    AuthenticatedUser,
    account_store,
    require_admin_user,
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


class StatusUpdate(_Strict):
    is_active: bool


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


def _store(request: Request) -> AccountStore:
    store = account_store(request)
    if store is None:
        log.error("account-store-unavailable: no accounts database is configured")
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    return store


def _is_bootstrap(settings: WebSettings, actor: AuthenticatedUser) -> bool:
    # The bootstrap admin lives in the environment, never in the database
    # (its name is reserved there), and is the only account without an e-mail.
    return (
        bool(settings.bootstrap_admin_username)
        and actor.username == settings.bootstrap_admin_username
        and actor.email is None
    )


def _target(store: AccountStore, user_id: int) -> AccountRecord:
    record = store.get_by_id(user_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Kullanıcı bulunamadı.")
    return record


def _guard(
    settings: WebSettings,
    actor: AuthenticatedUser,
    target: AccountRecord,
    *,
    grants_admin: bool = False,
) -> None:
    if target.username == actor.username:
        raise SelfActionForbiddenError("Kendi hesabınızı buradan değiştiremezsiniz.")
    if (target.role == ROLE_ADMIN or grants_admin) and not _is_bootstrap(settings, actor):
        raise AdminProtectedError(
            "Yönetici hesaplarını yalnızca başlangıç yöneticisi değiştirebilir."
        )


def _guards(settings: WebSettings, actor: AuthenticatedUser) -> dict:
    """The same rules as :func:`_guard`, enforced inside the UPDATE itself so a
    concurrent change between the check and the write cannot slip through."""
    return {
        "protect_admin": not _is_bootstrap(settings, actor),
        "not_username": actor.username,
    }


def _refused(
    store: AccountStore, settings: WebSettings, actor: AuthenticatedUser, user_id: int,
    *, pending_required: bool = False,
) -> None:
    """An atomic update matched no row: re-read and raise the reason."""
    current = _target(store, user_id)  # 404 if it disappeared
    _guard(settings, actor, current)
    if pending_required and not current.requested_role:
        raise NoPendingRequestError("Bu hesap için bekleyen bir rol talebi yok.")
    raise HTTPException(status_code=409, detail="Hesap bu sırada değişti; yeniden deneyin.")


def _entry(actor: AuthenticatedUser, action: str, detail: str) -> AuditEntry:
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
        _guard(settings, actor, target, grants_admin=payload.role == ROLE_ADMIN)
        updated = store.set_role(
            target.id, payload.role, **_guards(settings, actor),
            audit=_entry(actor, "role", f"{target.role}->{payload.role}"),
        )
        if updated is None:
            _refused(store, settings, actor, user_id)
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
    actor: AuthenticatedUser = Depends(_admin_actor),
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
        updated = store.set_active(
            target.id, payload.is_active, **_guards(settings, actor),
            audit=_entry(
                actor, "status",
                f"{_activity(target.is_active)}->{_activity(payload.is_active)}",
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
    actor: AuthenticatedUser = Depends(_admin_actor),
    settings: WebSettings = Depends(get_settings),
) -> Deleted:
    """Delete an account (its codes, provider keys and MFA go with it). The
    same rules as any other change; the username is held for a day so nobody
    can take it over at once."""
    store = _store(request)
    try:
        target = _target(store, user_id)
        _guard(settings, actor, target)
        deleted = store.delete_user(
            target.id, **_guards(settings, actor),
            audit=_entry(actor, "delete", f"username={target.username} role={target.role}"),
        )
        if deleted is None:
            _refused(store, settings, actor, user_id)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    _audit(request, actor, deleted, "deleted")
    return Deleted(id=deleted.id)

