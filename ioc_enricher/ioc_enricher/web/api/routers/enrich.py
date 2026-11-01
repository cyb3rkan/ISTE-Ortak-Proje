"""``POST /enrich`` and ``POST /enrich/batch``."""
from __future__ import annotations

from typing import Union

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from ....web.schemas import (
    BatchEnrichRequest,
    BatchEnrichResponse,
    EnrichmentDTO,
    EnrichRequest,
)
from ....web.service import EnrichmentService
from ....web.settings import WebSettings
from ..deps import get_enrichment_service, get_settings
from ..middleware.rate_limit import charge_ioc_units
from ..provider_credentials import user_provider_credentials
from ..security.auth import Principal
from ..security.user_auth import require_api_key_or_user

router = APIRouter(tags=["enrich"], dependencies=[Depends(require_api_key_or_user)])


@router.post(
    "/enrich",
    response_model=EnrichmentDTO,
    response_model_exclude_none=False,
    summary="Enrich a single IOC",
)
def enrich_single(
    payload: EnrichRequest,
    request: Request,
    service: EnrichmentService = Depends(get_enrichment_service),
    settings: WebSettings = Depends(get_settings),
    principal: Principal = Depends(require_api_key_or_user),
) -> Union[EnrichmentDTO, JSONResponse]:
    # One IOC unit (per-client minute budget + per-principal daily quota),
    # charged before any provider is called; 429 when it does not fit.
    rejected = charge_ioc_units(request, 1, principal.subject)
    if rejected is not None:
        return rejected
    # Adapter-level ValidationError / EnrichmentExecutionError are caught
    # by the global handlers in ``errors.py``. A signed-in user's own
    # provider keys (if any) are used, with a private cache namespace.
    # A saved report belongs to the caller.
    credentials, namespace = user_provider_credentials(request, settings)
    return service.enrich_single(
        payload, credentials=credentials, cache_namespace=namespace,
        owner=principal.subject,
    )


@router.post(
    "/enrich/batch",
    response_model=BatchEnrichResponse,
    response_model_exclude_none=False,
    summary="Enrich a batch of IOCs (max 50)",
)
def enrich_batch(
    payload: BatchEnrichRequest,
    request: Request,
    service: EnrichmentService = Depends(get_enrichment_service),
    settings: WebSettings = Depends(get_settings),
    principal: Principal = Depends(require_api_key_or_user),
) -> Union[BatchEnrichResponse, JSONResponse]:
    # A batch costs one IOC unit per unique IOC. If they do not all fit the
    # remaining budget / daily quota, the whole batch is refused with 429
    # before any provider is called — it is never run partially.
    rejected = charge_ioc_units(request, len(payload.unique_iocs()), principal.subject)
    if rejected is not None:
        return rejected
    credentials, namespace = user_provider_credentials(request, settings)
    return service.enrich_batch(
        payload, credentials=credentials, cache_namespace=namespace,
        owner=principal.subject,
    )
