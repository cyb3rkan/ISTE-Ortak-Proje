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
from ....web.audience import audience_for, shape_for_audience
from ....web.service import EnrichmentService
from ....web.settings import WebSettings
from ..deps import get_enrichment_service, get_settings
from ..middleware.rate_limit import charge_ioc_units, refund_ioc_units
from ..provider_credentials import EnrichmentCredentials, enrichment_credentials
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
    # Resolved before the body: a caller without a usable provider key is
    # refused (403) before any IOC unit is charged.
    own: EnrichmentCredentials = Depends(enrichment_credentials),
) -> Union[EnrichmentDTO, JSONResponse]:
    # One IOC unit (per-client minute budget + per-principal daily quota),
    # charged before any provider is called; 429 when it does not fit.
    rejected = charge_ioc_units(request, 1, principal.subject)
    if rejected is not None:
        return rejected
    # Adapter-level ValidationError / EnrichmentExecutionError are caught
    # by the global handlers in ``errors.py``. A signed-in user enriches with
    # their own verified keys only; API-key clients with the server keys.
    # A saved report belongs to the caller. The response carries exactly the
    # detail the caller's role may see (``web.audience``).
    audience = audience_for(principal)
    dto = service.enrich_single(
        payload, credentials=own.credentials, cache_namespace=own.cache_namespace,
        owner=principal.subject, audience=audience,
    )
    return shape_for_audience(dto, audience, own_key_providers=_own_key_providers(own))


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
    # Resolved before the body: a caller without a usable provider key is
    # refused (403) before any IOC unit is charged.
    own: EnrichmentCredentials = Depends(enrichment_credentials),
) -> Union[BatchEnrichResponse, JSONResponse]:
    # A batch costs one IOC unit per unique IOC. If they do not all fit the
    # remaining budget / daily quota, the whole batch is refused with 429
    # before any provider is called — it is never run partially.
    rejected = charge_ioc_units(request, len(payload.unique_iocs()), principal.subject)
    if rejected is not None:
        return rejected
    audience = audience_for(principal)
    response = service.enrich_batch(
        payload, credentials=own.credentials, cache_namespace=own.cache_namespace,
        owner=principal.subject, audience=audience,
    )
    providers = _own_key_providers(own)
    response = response.model_copy(update={
        "results": [
            shape_for_audience(dto, audience, own_key_providers=providers)
            for dto in response.results
        ],
    })
    # Items skipped once the batch budget ran out never reached a provider:
    # their units go back to the caller's budgets.
    skipped = response.summary.get("deadline_exceeded") or 0
    if isinstance(skipped, int) and skipped > 0:
        refund_ioc_units(request, skipped, principal.subject)
    return response


def _own_key_providers(own: EnrichmentCredentials):
    """Provider ids enriched with the caller's own keys (never the keys)."""
    return sorted(own.credentials) if own.credentials else []
