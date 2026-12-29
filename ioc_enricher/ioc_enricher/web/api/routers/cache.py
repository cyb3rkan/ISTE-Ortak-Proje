"""
``GET /cache`` and ``DELETE /cache``.

> Security note: ``DELETE /cache`` is an admin operation. It accepts a valid
> admin API key (server-to-server) or the user JWT of the bootstrap ("system")
> admin; stored admins ("manager") get a 403. A user's clear is audited.
> It additionally requires ``?confirm=true`` as a small barrier against
> accidental destructive curl-from-history mistakes.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from ....web.schemas import CacheStatsDTO
from ....web.service import EnrichmentService
from ....web.settings import WebSettings
from ..deps import get_enrichment_service, get_settings
from ..security.account_store import AccountStoreUnavailable, AuditEntry
from ..security.auth import AuthUnavailableError, Principal
from ..security.user_auth import (
    account_store,
    require_admin_api_key_or_admin_user,
    require_api_key_or_user,
)

router = APIRouter(tags=["cache"])


@router.get(
    "/cache",
    response_model=CacheStatsDTO,
    summary="Cache statistics (no IOC values exposed)",
    dependencies=[Depends(require_api_key_or_user)],
)
def cache_stats(
    service: EnrichmentService = Depends(get_enrichment_service),
) -> CacheStatsDTO:
    return service.get_cache_stats()


def _record_clear(request: Request, settings: WebSettings) -> None:
    """Audit a system administrator's clear. The cache is not part of the
    account database, so the record comes first: what cannot be recorded is
    not cleared."""
    store = account_store(request)
    if store is None:  # no account database, hence no audit log at all
        return
    try:
        store.record_audit(
            AuditEntry(
                actor=settings.bootstrap_admin_username, actor_account_id=None,
                action="cache-clear",
            ),
            None,
        )
    except AccountStoreUnavailable as exc:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.") from exc


@router.delete(
    "/cache",
    status_code=status.HTTP_200_OK,
    summary="Clear the enrichment cache (admin operation — requires confirm=true)",
)
def clear_cache(
    request: Request,
    principal: Principal = Depends(require_admin_api_key_or_admin_user),
    settings: WebSettings = Depends(get_settings),
    confirm: bool = Query(default=False, description="Must be true to proceed."),
    service: EnrichmentService = Depends(get_enrichment_service),
) -> dict:
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="clear_cache requires ?confirm=true",
        )
    if principal.auth_type == "user":
        _record_clear(request, settings)
    result = service.clear_cache()
    return {
        "cleared": bool(result.get("cleared")),
        "removed_entries": int(result.get("removed_entries", 0)),
        "message": "Cache cleared." if result.get("cleared") else "Cache clear failed.",
    }
