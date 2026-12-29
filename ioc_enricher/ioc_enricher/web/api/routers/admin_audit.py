"""
Yönetici denetim kaydı: ``GET {api_prefix}/admin/audit``.

Yalnızca ``admin`` rolündeki kullanıcı JWT'si ile (yönetici MFA politikası
dahil). Sayfalı, en yeni kayıt önce; işlem türü, hesap ve UTC zaman aralığına
göre süzülür (``total`` süzülmüş toplamdır). Kayıtlar yönetici
değişikliklerini (rol, SOC kararı, durum, silme), hesap sahibinin kendi
hesabını silmesini, MFA ve güvenlik olaylarını tutar; e-posta, parola, kod
veya secret içermez.

``system`` bütün kayıtları görür. ``manager`` yalnızca user / analyst
hesaplarıyla ilgili kayıtları ve duyuruları görür; süzgeç sorgunun içindedir,
gizli kayıtlar ``total`` değerine de girmez.

``GET {api_prefix}/admin/audit/export`` aynı süzgeçlerle CSV indirir (yalnızca
``system`` yönetici).
"""
from __future__ import annotations

import csv
import io
import math
import re
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security.account_store import (
    AccountStoreUnavailable,
    AuditAction,
    AuditEntry,
    AuditRecord,
)
from ..security.auth import AuthUnavailableError
from ..security.user_auth import (
    AuthenticatedUser,
    account_store,
    is_system_admin,
    require_admin_user,
    require_system_admin,
)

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


def _invalid(field: str, message: str, source: str = "query") -> RequestValidationError:
    return RequestValidationError([{
        "loc": (source, field), "msg": message, "type": "value_error",
    }])


def _epoch(field: str, value: Optional[str], source: str = "query") -> Optional[int]:
    """Whole seconds, rounded up: rows hold whole seconds, so both
    ``at >= since`` and ``at < until`` keep their meaning."""
    if value is None:
        return None
    try:
        return math.ceil(datetime.fromisoformat(value).timestamp())
    except (ValueError, OverflowError) as exc:
        raise _invalid(field, "Geçersiz tarih.", source) from exc


def _range(since: Optional[str], until: Optional[str]) -> tuple[Optional[int], Optional[int]]:
    start, end = _epoch("since", since), _epoch("until", until)
    if start is not None and end is not None and start >= end:
        raise _invalid("until", "Bitiş, başlangıçtan sonra olmalıdır.")
    return start, end


def _admin(request: Request, settings: WebSettings = Depends(get_settings)) -> AuthenticatedUser:
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    return require_admin_user(request, settings)


def _system(request: Request, settings: WebSettings = Depends(get_settings)) -> AuthenticatedUser:
    actor = _admin(request, settings)
    require_system_admin(settings, actor)
    return actor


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
    actor: AuthenticatedUser = Depends(_admin),
    settings: WebSettings = Depends(get_settings),
) -> AuditPage:
    """The system administrator sees every record; a manager those about user
    and analyst accounts and the announcement (rows and ``total`` alike)."""
    start, end = _range(since, until)
    store = account_store(request)
    if store is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    try:
        records, total = store.list_audit(
            limit=limit, offset=offset, actions=action, account_id=account_id,
            since=start, until=end, manager_view=not is_system_admin(settings, actor),
        )
    except AccountStoreUnavailable as exc:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.") from exc
    return AuditPage(entries=[_view(r) for r in records], total=total, limit=limit, offset=offset)


#: Response headers of the export (exposed to the browser by CORS): "true"
#: when more rows matched than the file holds, and how many matched.
EXPORT_TRUNCATED_HEADER = "X-Audit-Export-Truncated"
EXPORT_TOTAL_HEADER = "X-Audit-Export-Total"

_CSV_COLUMNS = (
    "id", "at", "actor", "actor_account_id", "target_id", "target_username",
    "target_exists", "action", "detail",
)
# A spreadsheet runs a cell that starts with one of these as a formula. Text
# after a separator counts as a start too: a spreadsheet that splits on
# another separator (";" in Turkish Excel) sees a new cell there.
_FORMULA_RE = re.compile(r"(^|[;,\t\r\n])(?=[\s\"']*[=+\-@\uff1d\uff0b\uff0d\uff20])")


def _csv_cell(value: object) -> str:
    """Text for one cell, defused with an apostrophe where it could start a
    formula."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = _FORMULA_RE.sub(r"\1'", str(value))
    return "'" + text if text[:1] in ("\t", "\r", "\n") else text


def _csv(records: List[AuditRecord]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL)
    writer.writerow(_CSV_COLUMNS)
    for record in records:
        view = _view(record)
        writer.writerow([_csv_cell(getattr(view, name)) for name in _CSV_COLUMNS])
    return out.getvalue()


@router.get(
    "/export", response_class=Response, summary="Denetim kaydını CSV olarak indir",
    responses={200: {"content": {"text/csv": {}}}},
)
def export_audit(
    request: Request,
    action: List[AuditAction] = Query([], max_length=20),
    account_id: Optional[int] = Query(None, ge=1, le=2**63 - 1),
    since: Optional[str] = Query(None, pattern=_UTC_PATTERN),
    until: Optional[str] = Query(None, pattern=_UTC_PATTERN),
    actor: AuthenticatedUser = Depends(_system),
) -> Response:
    start, end = _range(since, until)
    store = account_store(request)
    if store is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    try:
        records, total = store.export_audit(
            actions=action, account_id=account_id, since=start, until=end,
            audit=AuditEntry(
                actor=actor.username, actor_account_id=actor.account_id, action="audit-export"
            ),
        )
    except AccountStoreUnavailable as exc:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.") from exc
    return Response(
        # The BOM makes spreadsheets read the file as UTF-8.
        content=("\ufeff" + _csv(records)).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="audit-log.csv"',
            "Cache-Control": "no-store",
            EXPORT_TRUNCATED_HEADER: "true" if total > len(records) else "false",
            EXPORT_TOTAL_HEADER: str(total),
        },
    )
