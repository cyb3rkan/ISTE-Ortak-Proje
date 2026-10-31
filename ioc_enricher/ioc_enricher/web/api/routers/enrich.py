"""``POST /enrich`` and ``POST /enrich/batch``."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ....web.schemas import (
    BatchEnrichRequest,
    BatchEnrichResponse,
    EnrichmentDTO,
    EnrichRequest,
)
from ....web.service import EnrichmentService
from ....web.settings import WebSettings
from ..deps import get_enrichment_service, get_settings
from ..provider_credentials import user_provider_credentials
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
) -> EnrichmentDTO:
    # Adapter-level ValidationError / EnrichmentExecutionError are caught
    # by the global handlers in ``errors.py``. A signed-in user's own
    # provider keys (if any) are used, with a private cache namespace.
    credentials, namespace = user_provider_credentials(request, settings)
    return service.enrich_single(payload, credentials=credentials, cache_namespace=namespace)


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
) -> BatchEnrichResponse:
    credentials, namespace = user_provider_credentials(request, settings)
    return service.enrich_batch(payload, credentials=credentials, cache_namespace=namespace)
