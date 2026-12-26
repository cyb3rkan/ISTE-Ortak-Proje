"""
Yönetici denetim kaydı: ``GET {api_prefix}/admin/audit``.

Yalnızca ``admin`` rolündeki kullanıcı JWT'si ile (yönetici MFA politikası
dahil). Sayfalı, en yeni kayıt önce; işlem türü, hesap ve UTC zaman aralığına
göre süzülür (``total`` süzülmüş toplamdır). Kayıtlar yönetici
değişikliklerini (rol, SOC kararı, durum, silme), hesap sahibinin kendi
hesabını silmesini, MFA ve güvenlik olaylarını tutar; e-posta, parola, kod
veya secret içermez.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security.account_store import AccountStoreUnavailable, AuditAction, AuditRecord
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
    # Name at the time of the event (older rows: the account's current name);
    # null when neither is known.
    target_username: Optional[str]
    target_exists: bool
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
        target_id=record.target_id, target_username=record.target_username,
        target_exists=record.target_exists, action=record.action, detail=record.detail,
    )


#: UTC only ("...Z", as ``Date.toISOString()`` writes it): no ambiguous zone.
_UTC_PATTERN = (
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
)


def _invalid(field: str, message: str) -> RequestValidationError:
    return RequestValidationError([{
        "loc": ("query", field), "msg": message, "type": "value_error",
    }])


def _epoch(field: str, value: Optional[str]) -> Optional[int]:
    """Whole seconds, rounded up: rows hold whole seconds, so both
    ``at >= since`` and ``at < until`` keep their meaning."""
    if value is None:
        return None
    try:
        return math.ceil(datetime.fromisoformat(value).timestamp())
    except (ValueError, OverflowError) as exc:
        raise _invalid(field, "Geçersiz tarih.") from exc


def _admin(request: Request, settings: WebSettings = Depends(get_settings)) -> AuthenticatedUser:
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    return require_admin_user(request, settings)


@router.get("", response_model=AuditPage, summary="Yönetici denetim kaydı")
def list_audit(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=10_000_000),
    action: List[AuditAction] = Query([], max_length=20, description="İşlem türü (tekrarlanabilir)"),
    account_id: Optional[int] = Query(
        None, ge=1, le=2**63 - 1, description="Hedefi veya yapanı bu hesap olan kayıtlar"
    ),
    since: Optional[str] = Query(None, pattern=_UTC_PATTERN, description="UTC, dahil"),
    until: Optional[str] = Query(None, pattern=_UTC_PATTERN, description="UTC, hariç"),
    _actor: AuthenticatedUser = Depends(_admin),
) -> AuditPage:
    start, end = _epoch("since", since), _epoch("until", until)
    if start is not None and end is not None and start >= end:
        raise _invalid("until", "Bitiş, başlangıçtan sonra olmalıdır.")
    store = account_store(request)
    if store is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    try:
        records, total = store.list_audit(
            limit=limit, offset=offset, actions=action, account_id=account_id,
            since=start, until=end,
        )
    except AccountStoreUnavailable as exc:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.") from exc
    return AuditPage(entries=[_view(r) for r in records], total=total, limit=limit, offset=offset)
