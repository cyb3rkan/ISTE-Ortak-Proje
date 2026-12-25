"""
The role-based report view is applied by the API itself.

``POST /enrich``, ``POST /enrich/batch`` and ``GET /reports/{id}`` return the
view of the caller's role; a ``user`` account cannot obtain the technical
fields by calling the API directly.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.provider_credentials import (
    EnrichmentCredentials,
    enrichment_credentials,
)
from ioc_enricher.web.api.security.auth import Principal
from ioc_enricher.web.api.security.user_auth import require_api_key_or_user
from ioc_enricher.web.schemas import BatchEnrichResponse
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService
from .conftest import _API_KEY
from .test_report_audience import _dto

_REPORT_ID = "6f1c2b4e-1111-4222-8333-944455556666"

_USER = Principal(auth_type="user", scope="user", subject="user:1")
_ANALYST = Principal(auth_type="user", scope="analyst", subject="user:2")
_ADMIN = Principal(auth_type="user", scope="admin", subject="user:3")


class _RichService(FakeService):
    """Returns a DTO with every technical field filled in."""

    def __init__(self) -> None:
        super().__init__()
        self.audiences: List[Optional[str]] = []
        self.stored: Dict[str, Any] = {}

    def enrich_single(self, request, credentials=None, cache_namespace=None, owner=None,
                      audience=None):
        self.audiences.append(audience)
        dto = _dto()
        dto.ioc = request.ioc
        return dto

    def enrich_batch(self, request, credentials=None, cache_namespace=None, owner=None,
                     audience=None):
        self.audiences.append(audience)
        results = []
        for ioc in request.unique_iocs():
            dto = _dto()
            dto.ioc = ioc
            results.append(dto)
        return BatchEnrichResponse(results=results, errors=[], summary={"unique": len(results)})

    def get_report(self, report_id, owner=None):
        return self.stored.get(report_id)


def _client(principal: Principal, service: _RichService) -> TestClient:
    app = create_app(WebSettings(auth_enabled=True, api_keys=[_API_KEY], rate_limit_enabled=False))
    app.dependency_overrides[get_enrichment_service] = lambda: service
    app.dependency_overrides[require_api_key_or_user] = lambda: principal
    app.dependency_overrides[enrichment_credentials] = lambda: EnrichmentCredentials(
        {"abuseipdb": "user-key-value-1234"}, "user-1-abc"
    )
    return TestClient(app, raise_server_exceptions=False)


def _enrich(principal: Principal, service: Optional[_RichService] = None) -> Dict[str, Any]:
    r = _client(principal, service or _RichService()).post("/api/v1/enrich", json={"ioc": "8.8.8.8"})
    assert r.status_code == 200, r.text
    return r.json()


# --- POST /enrich ----------------------------------------------------------------

def test_user_gets_the_plain_view_from_the_api() -> None:
    body = _enrich(_USER)
    assert body["meta"]["audience"] == "everyday"
    abuse = body["providers"][0]
    assert abuse["response_time_ms"] is None
    assert "isp" not in abuse["data_summary"]
    assert body["risk"]["calibration_note"] is None
    assert body["ai_analysis"]["analyst_note"] == ""
    assert "execution_time_ms" not in body["meta"] and "admin" not in body["meta"]


def test_analyst_gets_the_full_technical_view() -> None:
    body = _enrich(_ANALYST)
    assert body["meta"]["audience"] == "analyst"
    assert body["providers"][0]["response_time_ms"] == 321.5
    assert body["providers"][0]["data_summary"]["isp"] == "Example ISP"
    assert body["ai_analysis"]["analyst_note"] == "pivot on ASN"
    assert "admin" not in body["meta"]


def test_admin_gets_technical_view_plus_operations() -> None:
    body = _enrich(_ADMIN)
    assert body["meta"]["audience"] == "admin"
    assert body["providers"][0]["response_time_ms"] == 321.5
    admin = body["meta"]["admin"]
    assert admin["providers_with_own_key"] == ["abuseipdb"]
    assert "user-key-value-1234" not in str(body)


def test_api_key_integrations_keep_the_full_report() -> None:
    principal = Principal(auth_type="api_key", scope="api", subject="api_key")
    assert _enrich(principal)["meta"]["audience"] == "analyst"


def test_the_service_is_told_the_audience() -> None:
    service = _RichService()
    _enrich(_USER, service)
    assert service.audiences == ["everyday"]


# --- POST /enrich/batch ----------------------------------------------------------

def test_every_batch_item_is_shaped_for_the_caller() -> None:
    service = _RichService()
    r = _client(_USER, service).post("/api/v1/enrich/batch", json={"iocs": ["8.8.8.8", "1.1.1.1"]})
    assert r.status_code == 200
    results = r.json()["results"]
    assert [x["meta"]["audience"] for x in results] == ["everyday", "everyday"]
    assert all(x["providers"][0]["response_time_ms"] is None for x in results)
    assert service.audiences == ["everyday"]


def test_batch_items_for_admin_carry_the_operations_block() -> None:
    r = _client(_ADMIN, _RichService()).post("/api/v1/enrich/batch", json={"iocs": ["8.8.8.8"]})
    assert r.json()["results"][0]["meta"]["admin"]["providers_with_own_key"] == ["abuseipdb"]


# --- GET /reports/{id} -----------------------------------------------------------

def _stored(fmt: str, content: Any, audience: Optional[str]) -> Dict[str, Any]:
    metadata: Dict[str, Any] = {"ioc_type": "ipv4"}
    if audience is not None:
        metadata["audience"] = audience
    return {"report_id": _REPORT_ID, "format": fmt, "created_at": "x",
            "metadata": metadata, "content": content}


def test_saved_json_report_is_shaped_for_the_reader() -> None:
    service = _RichService()
    service.stored[_REPORT_ID] = _stored("json", _dto().model_dump(mode="json"), "analyst")
    body = _client(_USER, service).get(f"/api/v1/reports/{_REPORT_ID}").json()
    assert body["content"]["meta"]["audience"] == "everyday"
    assert body["content"]["providers"][0]["response_time_ms"] is None


def test_saved_json_report_for_analyst_is_full() -> None:
    service = _RichService()
    service.stored[_REPORT_ID] = _stored("json", _dto().model_dump(mode="json"), "analyst")
    body = _client(_ANALYST, service).get(f"/api/v1/reports/{_REPORT_ID}").json()
    assert body["content"]["providers"][0]["response_time_ms"] == 321.5


@pytest.mark.parametrize("saved_for", ["analyst", "admin", None])
def test_technical_markdown_is_not_served_to_a_plain_reader(saved_for) -> None:
    service = _RichService()
    service.stored[_REPORT_ID] = _stored("markdown", "# technical", saved_for)
    r = _client(_USER, service).get(f"/api/v1/reports/{_REPORT_ID}")
    assert r.status_code == 404


def test_plain_markdown_is_served_to_its_plain_owner() -> None:
    service = _RichService()
    service.stored[_REPORT_ID] = _stored("markdown", "# plain", "everyday")
    r = _client(_USER, service).get(f"/api/v1/reports/{_REPORT_ID}")
    assert r.status_code == 200 and r.json()["content"] == "# plain"
