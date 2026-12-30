"""
Sistem yöneticisi uçları (yalnızca ``system``: env tabanlı bootstrap admin).

- ``GET /admin/system``                — salt okunur sistem özeti.
- ``PUT /admin/settings/registration`` — yeni kayıtları açar / kapatır.

Özet yalnızca sayı, sürüm ve açık/kapalı bilgisi taşır: anahtar, dosya yolu,
IOC, e-posta veya env değeri dönmez; dış servise istek atılmaz.
"""
from __future__ import annotations

import logging
import time
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict

from ....web.schemas import CacheStatsDTO
from ....web.service import EnrichmentService
from ....web.settings import WebSettings
from ..deps import get_enrichment_service, get_settings
from ..security.account_store import AccountStoreUnavailable
from ..security.auth import RegistrationLockedError
from ..security.user_auth import AuthenticatedUser
from .accounts import EmailDelivery, _delivery, _mailer
from .ai_comments import ai_switched_on
from .admin_users import _entry, _store, _system_actor, _unavailable

log = logging.getLogger("ioc_enricher.web.auth")

router = APIRouter(tags=["admin"], prefix="/admin")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegistrationSetting(_Strict):
    # What visitors get: the administrators' switch and the environment.
    enabled: bool
    # The environment keeps registration closed; it cannot be opened here.
    locked_by_server: bool


class RegistrationUpdate(_Strict):
    enabled: bool


class ProviderState(_Strict):
    name: str
    configured: bool


class SystemStatus(_Strict):
    version: str
    uptime_seconds: int
    schema_version: Optional[int]
    database_size_bytes: int
    providers: List[ProviderState]
    ai_enabled: bool
    email_delivery: EmailDelivery
    admin_mfa_required: bool
    registration: RegistrationSetting
    cache: CacheStatsDTO
    accounts_by_role: Dict[str, int]


def _registration(settings: WebSettings, is_open: bool) -> RegistrationSetting:
    return RegistrationSetting(
        enabled=settings.registration_enabled and is_open,
        locked_by_server=not settings.registration_enabled,
    )


@router.get("/system", response_model=SystemStatus, summary="Sistem özeti")
def system_status(
    request: Request,
    _actor: AuthenticatedUser = Depends(_system_actor),
    settings: WebSettings = Depends(get_settings),
    service: EnrichmentService = Depends(get_enrichment_service),
) -> SystemStatus:
    store = _store(request)
    try:
        stats, is_open = store.stats(), store.registration_open()
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    status = service.get_provider_status()
    return SystemStatus(
        version=settings.app_version,
        uptime_seconds=int(time.monotonic() - request.app.state.started_at),
        schema_version=stats.schema_version,
        database_size_bytes=stats.size_bytes,
        providers=[
            ProviderState(name=p.name, configured=p.configured) for p in status.providers
        ],
        ai_enabled=status.ai_enabled and ai_switched_on(request),
        email_delivery=_delivery(_mailer(request)),
        admin_mfa_required=settings.require_admin_mfa,
        registration=_registration(settings, is_open),
        cache=service.get_cache_stats(),
        accounts_by_role=stats.accounts_by_role,
    )


@router.put(
    "/settings/registration", response_model=RegistrationSetting,
    summary="Yeni kayıtları aç / kapat",
)
def set_registration(
    payload: RegistrationUpdate,
    request: Request,
    actor: AuthenticatedUser = Depends(_system_actor),
    settings: WebSettings = Depends(get_settings),
) -> RegistrationSetting:
    """Only new registrations: pending e-mail verifications keep working."""
    if payload.enabled and not settings.registration_enabled:
        raise RegistrationLockedError(
            "Kayıt sunucu yapılandırmasında kapalı; buradan açılamaz."
        )
    try:
        changed = _store(request).set_registration_open(
            payload.enabled, audit=_entry(actor, "registration", None)
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if changed:
        log.info(
            "admin-setting-change rid=%s actor=%s registration=%s",
            getattr(request.state, "request_id", None), actor.username,
            "open" if payload.enabled else "closed",
        )
    return _registration(settings, payload.enabled)
