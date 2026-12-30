"""
Duyurular: en fazla bir aktif duyuru ve geçmişi.

- ``GET    /announcement``             — aktif duyuru; oturum açmış herkes okur.
- ``GET    /announcements``            — son 50 duyuru ve okunmamış sayısı.
- ``POST   /announcements/read``       — verilen duyuruya kadar okundu sayar.
- ``PUT    /admin/announcement``       — yeni duyuru yayınlar; önceki geçmişe geçer
  (yalnızca manager).
- ``DELETE /admin/announcement``       — duyuruyu yayından kaldırır, geçmişte kalır
  (yalnızca manager).
- ``DELETE /admin/announcements/{id}`` — duyuruyu kalıcı siler (yalnızca manager).

Okundu bilgisi kayıtlı hesaba aittir; env tabanlı Sistem Yöneticisi'nin hesabı
olmadığı için onda ``read`` ve ``unread_count`` ``null`` olur.

Metin düz metindir; istemci onu HTML olarak yorumlamamalıdır.
"""
from __future__ import annotations

import re
import time
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security.account_store import AccountStoreUnavailable, Announcement, AnnouncementStatus
from ..security.auth import AuthForbiddenError
from ..security.user_auth import AuthenticatedUser, require_user
from .admin_audit import _UTC_PATTERN, _epoch, _invalid
from .admin_users import _entry, _manager_actor, _still_admin, _store, _unavailable, _utc

router = APIRouter(tags=["announcement"])

MESSAGE_MAX = 300
# Control characters (a line feed is allowed) and the direction overrides that
# can make text read differently from what it says.
_FORBIDDEN_RE = re.compile(
    r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]"
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AnnouncementUpdate(_Strict):
    message: str = Field(..., min_length=1, max_length=MESSAGE_MAX)
    level: Literal["info", "warning"]
    expires_at: Optional[str] = Field(None, pattern=_UTC_PATTERN, description="UTC")

    @field_validator("message")
    @classmethod
    def _message(cls, value: str) -> str:
        value = value.replace("\r\n", "\n").strip()
        if not value:
            raise ValueError("duyuru metni boş olamaz")
        if _FORBIDDEN_RE.search(value):
            raise ValueError("duyuru düz metin olmalıdır (kontrol karakteri içeremez)")
        return value


class AnnouncementView(_Strict):
    message: str
    level: str
    expires_at: Optional[str]
    updated_at: str


class AnnouncementResponse(_Strict):
    announcement: Optional[AnnouncementView]


class AnnouncementCleared(_Strict):
    # False: there was nothing to remove.
    cleared: bool


#: The largest id SQLite can hold.
_ID_MAX = 2**63 - 1


class AnnouncementHistoryItem(_Strict):
    id: int
    message: str
    level: str
    published_at: str
    expires_at: Optional[str]
    # When it was removed or replaced; null while active and when it expired.
    ended_at: Optional[str]
    status: AnnouncementStatus
    read: Optional[bool]


class AnnouncementHistory(_Strict):
    announcements: List[AnnouncementHistoryItem]
    unread_count: Optional[int]


class AnnouncementRead(_Strict):
    up_to_id: int = Field(..., ge=1, le=_ID_MAX)


class AnnouncementUnread(_Strict):
    unread_count: Optional[int]


class AnnouncementDeleted(_Strict):
    deleted: bool = True
    id: int


def _response(item: Optional[Announcement]) -> AnnouncementResponse:
    if item is None:
        return AnnouncementResponse(announcement=None)
    return AnnouncementResponse(announcement=AnnouncementView(
        message=item.message,
        level=item.level,
        expires_at=None if item.expires_at is None else _utc(item.expires_at),
        updated_at=_utc(item.updated_at),
    ))


def _reader(
    request: Request, settings: WebSettings = Depends(get_settings)
) -> AuthenticatedUser:
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    return require_user(request, settings)


@router.get("/announcement", response_model=AnnouncementResponse, summary="Aktif duyuru")
def read_announcement(
    request: Request, _user: AuthenticatedUser = Depends(_reader)
) -> AnnouncementResponse:
    try:
        return _response(_store(request).get_announcement())
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc


@router.get(
    "/announcements", response_model=AnnouncementHistory, summary="Duyuru geçmişi"
)
def read_history(
    request: Request, user: AuthenticatedUser = Depends(_reader)
) -> AnnouncementHistory:
    try:
        items = _store(request).announcement_history(user.account_id)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AnnouncementHistory(
        announcements=[
            AnnouncementHistoryItem(
                id=item.id, message=item.message, level=item.level,
                published_at=_utc(item.published_at),
                expires_at=None if item.expires_at is None else _utc(item.expires_at),
                ended_at=None if item.ended_at is None else _utc(item.ended_at),
                status=item.status, read=item.read,
            )
            for item in items
        ],
        unread_count=(
            None if user.account_id is None else sum(item.read is False for item in items)
        ),
    )


@router.post(
    "/announcements/read", response_model=AnnouncementUnread, summary="Duyuruları okundu say"
)
def mark_read(
    payload: AnnouncementRead, request: Request, user: AuthenticatedUser = Depends(_reader)
) -> AnnouncementUnread:
    if user.account_id is None:
        return AnnouncementUnread(unread_count=None)
    try:
        unread = _store(request).mark_announcements_read(user.account_id, payload.up_to_id)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AnnouncementUnread(unread_count=unread)


@router.put(
    "/admin/announcement", response_model=AnnouncementResponse, summary="Duyuruyu yaz"
)
def set_announcement(
    payload: AnnouncementUpdate,
    request: Request,
    actor: AuthenticatedUser = Depends(_manager_actor),
) -> AnnouncementResponse:
    expires_at = _epoch("expires_at", payload.expires_at, source="body")
    if expires_at is not None and expires_at <= time.time():
        raise _invalid("expires_at", "Bitiş zamanı gelecekte olmalıdır.", "body")
    # The text itself stays out of the audit record (it is free text).
    detail = f"level={payload.level} until={'-' if expires_at is None else _utc(expires_at)}"
    try:
        saved = _store(request).set_announcement(
            payload.message, payload.level, expires_at,
            actor_id=actor.account_id, audit=_entry(actor, "announcement-set", detail),
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if saved is None:  # demoted or disabled while the request ran
        raise AuthForbiddenError("Administrator privileges are required.")
    return _response(saved)


@router.delete(
    "/admin/announcement", response_model=AnnouncementCleared, summary="Duyuruyu kaldır"
)
def clear_announcement(
    request: Request, actor: AuthenticatedUser = Depends(_manager_actor)
) -> AnnouncementCleared:
    store = _store(request)
    try:
        cleared = store.clear_announcement(
            actor_id=actor.account_id, audit=_entry(actor, "announcement-clear", None)
        )
        if not cleared:
            _still_admin(store, actor)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AnnouncementCleared(cleared=cleared)


@router.delete(
    "/admin/announcements/{announcement_id}", response_model=AnnouncementDeleted,
    summary="Duyuruyu kalıcı sil",
)
def delete_announcement(
    request: Request,
    announcement_id: int = Path(..., ge=1, le=_ID_MAX),
    actor: AuthenticatedUser = Depends(_manager_actor),
) -> AnnouncementDeleted:
    store = _store(request)
    try:
        deleted = store.delete_announcement(
            announcement_id, actor_id=actor.account_id,
            audit=_entry(actor, "announcement-delete", f"id={announcement_id}"),
        )
        if not deleted:
            _still_admin(store, actor)
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="Duyuru bulunamadı.")
    return AnnouncementDeleted(id=announcement_id)
