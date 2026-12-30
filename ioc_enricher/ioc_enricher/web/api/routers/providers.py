"""``GET /providers``."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from ....web.schemas import ProviderStatusResponse
from ....web.service import EnrichmentService
from ..deps import get_enrichment_service
from ..security.user_auth import require_api_key_or_user
from .ai_comments import ai_switched_on

router = APIRouter(
    tags=["providers"], dependencies=[Depends(require_api_key_or_user)]
)


@router.get(
    "/providers",
    response_model=ProviderStatusResponse,
    summary="List provider configuration and runtime status (no secrets)",
)
def list_providers(
    request: Request,
    service: EnrichmentService = Depends(get_enrichment_service),
) -> ProviderStatusResponse:
    status = service.get_provider_status()
    if status.ai_enabled and not ai_switched_on(request):
        status = status.model_copy(update={"ai_enabled": False})
    return status
