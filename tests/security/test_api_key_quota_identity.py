"""
Each API key has its own daily IOC quota.

All API keys share one *owner* identity for reports (``Principal.subject ==
"api_key"``, so a key rotation does not orphan reports), but the daily IOC
quota is counted per key: one integration cannot exhaust another's quota.
The quota identity is a hash prefix of the key, never the key itself.
"""
from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.settings import WebSettings

from .conftest import _API_KEY

_SECOND_KEY = "Qm4#Zr8!Lp2$Wx6@Tn9^Hv3&Kb7*Ds5%"


def _client(fake) -> TestClient:
    app = create_app(WebSettings(
        rate_limit_per_minute=1000, batch_rate_limit_per_minute=1000,
        ioc_rate_limit_per_minute=1000, daily_ioc_quota=2,
        auth_enabled=True, api_keys=[_API_KEY, _SECOND_KEY],
    ))
    app.dependency_overrides[get_enrichment_service] = lambda: fake
    return TestClient(app, raise_server_exceptions=False)


def _enrich(client: TestClient, key: str):
    return client.post("/api/v1/enrich", json={"ioc": "8.8.8.8"}, headers={"X-API-Key": key})


def test_each_api_key_has_its_own_daily_quota(fake_service) -> None:
    client = _client(fake_service)
    assert _enrich(client, _API_KEY).status_code == 200
    assert _enrich(client, _API_KEY).status_code == 200
    assert _enrich(client, _API_KEY).status_code == 429
    # The other key is unaffected.
    assert _enrich(client, _SECOND_KEY).status_code == 200


def test_quota_identity_is_not_the_key(fake_service) -> None:
    client = _client(fake_service)
    _enrich(client, _API_KEY)
    limiter = client.app.state.rate_limiter
    daily_ids = [client_id for (route, client_id) in limiter._state if route == "enrich_ioc_daily"]
    digest = hashlib.sha256(_API_KEY.encode()).hexdigest()[:16]
    assert daily_ids == [f"api_key:{digest}"]
    assert all(_API_KEY not in i for i in daily_ids)
