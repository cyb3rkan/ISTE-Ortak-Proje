"""``POST /enrich`` and ``POST /enrich/batch``."""
from __future__ import annotations

from typing import Optional, Union

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from ....web.schemas import (
    BatchEnrichRequest,
    BatchEnrichResponse,
    EnrichmentDTO,
    EnrichRequest,
)
from ....web.audience import audience_for, shape_for_audience
from ....web.service import EnrichmentService, LookupBusyError, LookupQuotaExceededError
from ....web.settings import WebSettings
from ..deps import get_enrichment_service, get_settings
from ..middleware.rate_limit import charge_ioc_units, refund_ioc_units, too_many_requests
from ..provider_credentials import EnrichmentCredentials, enrichment_credentials
from ..security.auth import Principal
from ..security.user_auth import require_api_key_or_user

#: ``Retry-After`` when another request is looking the same IOC up.
_BUSY_RETRY_SECONDS = 5
#: Batch errors of IOCs that never reached a provider.
_NOT_LOOKED_UP = frozenset({"deadline_exceeded", "busy"})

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
    # charged before any provider is called; 429 when it does not fit. Free
    # when the caller's own cache holds the result, missing answers included.
    cached = service.cached_iocs([payload.ioc], payload.use_cache, own.cache_namespace)
    if not cached:
        rejected = charge_ioc_units(request, 1, principal.subject)
        if rejected is not None:
            return rejected
    # Adapter-level ValidationError / EnrichmentExecutionError are caught
    # by the global handlers in ``errors.py``. A signed-in user enriches with
    # their own verified keys only; API-key clients with the server keys.
    # A saved report belongs to the caller. The response carries exactly the
    # detail the caller's role may see (``web.audience``).
    audience = audience_for(principal)
    late = _LateCharge(request, principal.subject)
    try:
        with own.metered() as metered:
            dto = service.enrich_single(
                payload, credentials=own.credentials, cache_namespace=own.cache_namespace,
                owner=principal.subject, audience=audience,
                **({"allow_lookup": late} if cached else {}), **metered,
            )
    except LookupBusyError as exc:
        if not cached:
            refund_ioc_units(request, 1, principal.subject)
        return too_many_requests(
            request, _BUSY_RETRY_SECONDS, str(exc), problem="lookup-busy"
        )
    except LookupQuotaExceededError:
        if late.rejected is None:  # pragma: no cover - only a refusal raises it
            raise
        return late.rejected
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
    # A batch costs one IOC unit per unique IOC that the caller's own cache
    # does not hold. If they do not all fit the remaining budget / daily
    # quota, the whole batch is refused with 429 before any provider is
    # called — it is never run partially.
    unique = payload.unique_iocs()
    cached = service.cached_iocs(unique, payload.use_cache, own.cache_namespace)
    rejected = charge_ioc_units(request, len(unique) - len(cached), principal.subject)
    if rejected is not None:
        return rejected
    audience = audience_for(principal)
    with own.metered() as metered:
        response = service.enrich_batch(
            payload, credentials=own.credentials, cache_namespace=own.cache_namespace,
            owner=principal.subject, audience=audience,
            **({
                "cached": cached, "allow_lookup": _LateCharge(request, principal.subject),
            } if cached else {}), **metered,
        )
    providers = _own_key_providers(own)
    response = response.model_copy(update={
        "results": [
            shape_for_audience(dto, audience, own_key_providers=providers)
            for dto in response.results
        ],
    })
    # Items skipped once the batch budget ran out, or while another request
    # looked them up, never reached a provider: their units go back to the
    # caller's budgets, if they cost any.
    skipped = sum(
        e.get("error_type") in _NOT_LOOKED_UP and e.get("ioc") not in cached
        for e in response.errors
    )
    if skipped > 0:
        refund_ioc_units(request, skipped, principal.subject)
    return response


class _LateCharge:
    """
    Charges one unit when an IOC that was free (cached) needs a full lookup
    after all, because its entry expired or was removed in between.
    """

    def __init__(self, request: Request, subject: Optional[str]) -> None:
        self._request = request
        self._subject = subject
        self.rejected: Optional[JSONResponse] = None

    def __call__(self) -> bool:
        rejected = charge_ioc_units(self._request, 1, self._subject, refundable=False)
        if rejected is not None:
            self.rejected = rejected
        return rejected is None


def _own_key_providers(own: EnrichmentCredentials):
    """Provider ids enriched with the caller's own keys (never the keys)."""
    return sorted(own.credentials) if own.credentials else []
