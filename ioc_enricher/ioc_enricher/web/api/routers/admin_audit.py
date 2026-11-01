"""
Yönetici denetim kaydı: ``GET {api_prefix}/admin/audit``.

Yalnızca ``admin`` rolündeki kullanıcı JWT'si ile (yönetici MFA politikası
dahil). Sayfalı, en yeni kayıt önce. Kayıtlar yönetici değişikliklerini
(rol, SOC kararı, durum, silme) ve MFA aç/kapat olaylarını tutar; e-posta,
parola, kod veya secret içermez.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security.account_store import AccountStoreUnavailable, AuditRecord
from ..security.auth import AuthUnavailableError
from ..security.user_auth import AuthenticatedUser, account_store, require_admin_user

router = APIRouter(tags=["admin"], prefix="/admin/audit")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuditView(_Strict):
    id: int
    at: str
    actor: str
    actor_account_id: Optional[int]
    target_id: Optional[int]
    action: str
    detail: Optional[str]


class AuditPage(_Strict):
    entries: List[AuditView]
    total: int
    limit: int
    offset: int


def _view(record: AuditRecord) -> AuditView:
    at = datetime.fromtimestamp(record.at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return AuditView(
        id=record.id, at=at, actor=record.actor, actor_account_id=record.actor_account_id,
        target_id=record.target_id, action=record.action, detail=record.detail,
    )


def _admin(request: Request, settings: WebSettings = Depends(get_settings)) -> AuthenticatedUser:
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    return require_admin_user(request, settings)


@router.get("", response_model=AuditPage, summary="Yönetici denetim kaydı")
def list_audit(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=10_000_000),
    _actor: AuthenticatedUser = Depends(_admin),
) -> AuditPage:
    store = account_store(request)
    if store is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    try:
        records, total = store.list_audit(limit=limit, offset=offset)
    except AccountStoreUnavailable as exc:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.") from exc
    return AuditPage(entries=[_view(r) for r in records], total=total, limit=limit, offset=offset)
