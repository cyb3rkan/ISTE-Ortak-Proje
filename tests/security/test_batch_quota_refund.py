"""
IOCs a batch never started (its time budget ran out) are not charged.

A batch is charged one IOC unit per unique IOC before it runs. Items skipped
with ``deadline_exceeded`` never reached a provider, so their units are given
back to both the per-minute budget and the daily quota.
"""
from __future__ import annotations

from typing import Optional

from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.schemas import BatchEnrichResponse
from ioc_enricher.web.settings import WebSettings

from .conftest import _API_KEY, FakeService

_HEADERS = {"X-API-Key": _API_KEY}


class _SkippingService(FakeService):
    """Reports the last *skipped* unique IOCs as deadline_exceeded."""

    def __init__(self, skipped: int) -> None:
        super().__init__()
        self._skipped = skipped

    def enrich_batch(self, request, credentials=None, cache_namespace=None, owner=None,
                     audience=None):
        unique = request.unique_iocs()
        done, skipped = unique[: len(unique) - self._skipped], unique[len(unique) - self._skipped:]
        return BatchEnrichResponse(
            results=[],
            errors=[
                {"ioc": v, "error_type": "deadline_exceeded", "message": "skipped"}
                for v in skipped
            ],
            summary={
                "total": len(request.iocs), "unique": len(unique), "success": len(done),
                "failed": len(skipped), "duplicates_removed": 0,
                "deadline_exceeded": len(skipped),
            },
        )


def _client(service: FakeService, *, per_minute: int = 1000, daily: int = 1000) -> TestClient:
    app = create_app(WebSettings(
        rate_limit_per_minute=1000, batch_rate_limit_per_minute=1000,
        ioc_rate_limit_per_minute=per_minute, daily_ioc_quota=daily,
        auth_enabled=True, api_keys=[_API_KEY],
    ))
    app.dependency_overrides[get_enrichment_service] = lambda: service
    return TestClient(app, raise_server_exceptions=False)


def _batch(client: TestClient, n: int):
    return client.post(
        "/api/v1/enrich/batch", json={"iocs": [f"10.0.0.{i}" for i in range(1, n + 1)]},
        headers=_HEADERS,
    )


def _single(client: TestClient) -> Optional[int]:
    return client.post("/api/v1/enrich", json={"ioc": "8.8.8.8"}, headers=_HEADERS).status_code


def test_skipped_items_return_to_the_minute_budget() -> None:
    client = _client(_SkippingService(skipped=2), per_minute=3)
    assert _batch(client, 3).status_code == 200  # 3 charged, 2 never started
    assert _single(client) == 200
    assert _single(client) == 200
    assert _single(client) == 429  # only the refunded units were available


def test_skipped_items_return_to_the_daily_quota() -> None:
    client = _client(_SkippingService(skipped=2), daily=3)
    assert _batch(client, 3).status_code == 200
    assert [_single(client), _single(client), _single(client)] == [200, 200, 429]


def test_processed_items_stay_charged() -> None:
    client = _client(_SkippingService(skipped=0), per_minute=3)
    assert _batch(client, 3).status_code == 200
    assert _single(client) == 429
