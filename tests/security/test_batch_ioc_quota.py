"""
IOC-unit rate limiting and the per-principal daily IOC quota.

A batch costs as many units as the unique IOCs it will enrich, from the same
per-client per-minute budget a single ``/enrich`` draws one unit from. A
batch that does not fit is rejected whole (429) before the service runs. On
top of that every principal has a daily IOC quota.
"""
from __future__ import annotations

from typing import List

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.provider_credentials import (
    EnrichmentCredentials,
    enrichment_credentials,
)
from ioc_enricher.web.api.middleware.rate_limit import (
    InMemoryRateLimiter,
    RedisRateLimiter,
)
from ioc_enricher.web.api.security.auth import Principal
from ioc_enricher.web.api.security.user_auth import require_api_key_or_user
from ioc_enricher.web.settings import WebSettings, load_settings

from .conftest import _ADMIN_API_KEY, _API_KEY, AUTH_HEADERS, FakeService

_RATE_LIMIT_TYPE = "https://errors.ioc-enricher.local/rate-limit"


def _client(
    fake: FakeService,
    *,
    rate_limit_enabled: bool = True,
    ioc_rate_limit_per_minute: int = 1000,
    daily_ioc_quota: int = 0,
) -> TestClient:
    settings = WebSettings(
        rate_limit_enabled=rate_limit_enabled,
        # Request-count limits stay out of the way: these tests are about units.
        rate_limit_per_minute=1000,
        batch_rate_limit_per_minute=1000,
        ioc_rate_limit_per_minute=ioc_rate_limit_per_minute,
        daily_ioc_quota=daily_ioc_quota,
        cors_allowed_origins=["http://localhost:5173"],
        auth_enabled=True,
        api_keys=[_API_KEY],
        admin_api_keys=[_ADMIN_API_KEY],
    )
    app = create_app(settings)
    app.dependency_overrides[get_enrichment_service] = lambda: fake
    return TestClient(app, raise_server_exceptions=False, headers=AUTH_HEADERS)


def _ips(n: int, prefix: str = "10.0.0") -> List[str]:
    return [f"{prefix}.{i}" for i in range(1, n + 1)]


def _assert_rate_limited(resp) -> None:
    assert resp.status_code == 429
    assert resp.headers["content-type"].startswith("application/problem+json")
    body = resp.json()
    assert body["type"] == _RATE_LIMIT_TYPE
    assert body["status"] == 429
    assert body["title"] == "Too many requests"
    assert int(resp.headers["retry-after"]) >= 1
    assert body["retry_after_seconds"] == int(resp.headers["retry-after"])


# ---------------------------------------------------------------------------
# Per-minute IOC budget
# ---------------------------------------------------------------------------

class TestBatchCostsUnits:
    def test_batch_over_remaining_budget_is_rejected_whole(self, fake_service) -> None:
        client = _client(fake_service, ioc_rate_limit_per_minute=10)

        assert client.post("/api/v1/enrich/batch", json={"iocs": _ips(8)}).status_code == 200
        calls_before = len(fake_service.batch_calls)

        over = client.post("/api/v1/enrich/batch", json={"iocs": _ips(3, "10.0.1")})
        _assert_rate_limited(over)
        # Rejected before the service ran: nothing was partially enriched.
        assert len(fake_service.batch_calls) == calls_before

        # The rejected batch did not burn budget: 2 units are still left.
        assert client.post(
            "/api/v1/enrich/batch", json={"iocs": _ips(2, "10.0.2")}
        ).status_code == 200
        _assert_rate_limited(client.post("/api/v1/enrich", json={"ioc": "9.9.9.9"}))

    def test_duplicates_cost_one_unit(self, fake_service) -> None:
        client = _client(fake_service, ioc_rate_limit_per_minute=3)
        batch = {"iocs": ["1.1.1.1"] * 5 + ["2.2.2.2", " 2.2.2.2 "]}
        assert client.post("/api/v1/enrich/batch", json=batch).status_code == 200
        # 2 unique IOCs used 2 of 3 units.
        assert client.post("/api/v1/enrich", json={"ioc": "3.3.3.3"}).status_code == 200
        _assert_rate_limited(client.post("/api/v1/enrich", json={"ioc": "4.4.4.4"}))

    def test_single_enrich_shares_the_budget(self, fake_service) -> None:
        client = _client(fake_service, ioc_rate_limit_per_minute=5)
        for ip in _ips(5):
            assert client.post("/api/v1/enrich", json={"ioc": ip}).status_code == 200
        _assert_rate_limited(client.post("/api/v1/enrich/batch", json={"iocs": ["8.8.8.8"]}))
        assert fake_service.batch_calls == []

    def test_full_batch_fits_the_default_budget(self, fake_service) -> None:
        settings = WebSettings()
        assert settings.ioc_rate_limit_per_minute >= 50
        client = _client(
            fake_service, ioc_rate_limit_per_minute=settings.ioc_rate_limit_per_minute
        )
        assert client.post("/api/v1/enrich/batch", json={"iocs": _ips(50)}).status_code == 200

    def test_ten_full_batches_no_longer_pass_in_a_minute(self, fake_service) -> None:
        client = _client(
            fake_service, ioc_rate_limit_per_minute=WebSettings().ioc_rate_limit_per_minute
        )
        codes = [
            client.post(
                "/api/v1/enrich/batch", json={"iocs": _ips(50, f"10.{n}.0")}
            ).status_code
            for n in range(5)
        ]
        assert codes[0] == 200
        assert 429 in codes


# ---------------------------------------------------------------------------
# Daily per-principal quota
# ---------------------------------------------------------------------------

class TestDailyQuota:
    def test_daily_quota_rejects_with_problem_shape(self, fake_service) -> None:
        client = _client(fake_service, daily_ioc_quota=4)
        assert client.post("/api/v1/enrich/batch", json={"iocs": _ips(3)}).status_code == 200

        over = client.post("/api/v1/enrich/batch", json={"iocs": _ips(2, "10.0.1")})
        _assert_rate_limited(over)
        assert len(fake_service.batch_calls) == 1
        # Retry-After points at the end of the daily window, not the minute.
        assert int(over.headers["retry-after"]) > 60

        assert client.post("/api/v1/enrich", json={"ioc": "9.9.9.9"}).status_code == 200
        _assert_rate_limited(client.post("/api/v1/enrich", json={"ioc": "9.9.9.8"}))

    def test_daily_rejection_does_not_burn_the_minute_budget(self, fake_service) -> None:
        client = _client(fake_service, ioc_rate_limit_per_minute=5, daily_ioc_quota=3)
        assert client.post("/api/v1/enrich/batch", json={"iocs": _ips(3)}).status_code == 200
        _assert_rate_limited(client.post("/api/v1/enrich/batch", json={"iocs": _ips(2, "10.1.0")}))
        app = client.app
        limiter = app.state.rate_limiter
        # 3 of the 5 per-minute units are used; the rejected batch took none.
        assert limiter.consume("enrich_ioc_units", "testclient", 2) is None
        assert limiter.consume("enrich_ioc_units", "testclient", 1) is not None

    def test_daily_quota_is_per_principal(self, fake_service) -> None:
        client = _client(fake_service, daily_ioc_quota=2)
        current = {"subject": "user:1"}
        client.app.dependency_overrides[require_api_key_or_user] = lambda: Principal(
            auth_type="user", scope="analyst", subject=current["subject"]
        )
        # The quota is the subject, not provider keys (see test_provider_key_gate.py).
        client.app.dependency_overrides[enrichment_credentials] = lambda: EnrichmentCredentials(
            None, "test-" + current["subject"]
        )
        assert client.post("/api/v1/enrich/batch", json={"iocs": _ips(2)}).status_code == 200
        _assert_rate_limited(client.post("/api/v1/enrich", json={"ioc": "9.9.9.9"}))

        current["subject"] = "user:2"
        assert client.post("/api/v1/enrich/batch", json={"iocs": _ips(2)}).status_code == 200
        _assert_rate_limited(client.post("/api/v1/enrich", json={"ioc": "9.9.9.9"}))

    def test_zero_disables_the_daily_quota(self, fake_service) -> None:
        client = _client(fake_service, daily_ioc_quota=0)
        for n in range(3):
            assert client.post(
                "/api/v1/enrich/batch", json={"iocs": _ips(20, f"10.{n}.0")}
            ).status_code == 200


# ---------------------------------------------------------------------------
# Disabled rate limiting
# ---------------------------------------------------------------------------

def test_nothing_is_enforced_when_rate_limiting_is_disabled(fake_service) -> None:
    client = _client(
        fake_service, rate_limit_enabled=False, ioc_rate_limit_per_minute=1, daily_ioc_quota=1
    )
    for n in range(3):
        assert client.post(
            "/api/v1/enrich/batch", json={"iocs": _ips(10, f"10.{n}.0")}
        ).status_code == 200
        assert client.post("/api/v1/enrich", json={"ioc": "1.1.1.1"}).status_code == 200
    assert not hasattr(client.app.state, "rate_limiter")


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

class TestSettings:
    def test_defaults(self) -> None:
        s = WebSettings()
        assert s.ioc_rate_limit_per_minute == 60
        assert s.daily_ioc_quota == 500

    def test_env(self, monkeypatch) -> None:
        monkeypatch.setenv("IOC_WEB_IOC_RATE_LIMIT_PER_MIN", "75")
        monkeypatch.setenv("IOC_WEB_DAILY_IOC_QUOTA", "1234")
        s = load_settings()
        assert s.ioc_rate_limit_per_minute == 75
        assert s.daily_ioc_quota == 1234

    def test_env_defaults(self, monkeypatch) -> None:
        monkeypatch.delenv("IOC_WEB_IOC_RATE_LIMIT_PER_MIN", raising=False)
        monkeypatch.delenv("IOC_WEB_DAILY_IOC_QUOTA", raising=False)
        s = load_settings()
        assert s.ioc_rate_limit_per_minute == 60
        assert s.daily_ioc_quota == 500


# ---------------------------------------------------------------------------
# Limiter backends: multi-unit consume
# ---------------------------------------------------------------------------

class _CountingRedis:
    """Minimal fake of the redis-py calls the limiter makes (no expiry)."""

    def __init__(self) -> None:
        self.store: dict[str, int] = {}
        self.expiries: dict[str, int] = {}

    def incr(self, key: str) -> int:
        return self.incrby(key, 1)

    def incrby(self, key: str, amount: int) -> int:
        self.store[key] = self.store.get(key, 0) + int(amount)
        return self.store[key]

    def decrby(self, key: str, amount: int) -> int:
        self.store[key] = self.store.get(key, 0) - int(amount)
        return self.store[key]

    def expire(self, key: str, seconds: int) -> None:
        self.expiries[key] = seconds

    def ttl(self, key: str) -> int:
        return self.expiries.get(key, -1)


class _BrokenRedis:
    def __getattr__(self, _name):
        def _raise(*_a, **_kw):
            raise ConnectionError("redis is down")

        return _raise


class TestInMemoryConsume:
    def test_all_or_nothing(self) -> None:
        limiter = InMemoryRateLimiter()
        limiter.configure("units", 10)
        assert limiter.consume("units", "c", 8) is None
        assert limiter.consume("units", "c", 3) is not None  # rejected, nothing taken
        assert limiter.consume("units", "c", 2) is None
        assert limiter.consume("units", "c", 1) is not None

    def test_more_units_than_the_limit_never_fit(self) -> None:
        limiter = InMemoryRateLimiter()
        limiter.configure("units", 5)
        assert limiter.consume("units", "c", 6) is not None
        assert limiter.consume("units", "c", 5) is None

    def test_check_is_one_unit(self) -> None:
        limiter = InMemoryRateLimiter()
        limiter.configure("units", 2)
        assert limiter.check("units", "c") is None
        assert limiter.consume("units", "c", 1) is None
        assert limiter.check("units", "c") is not None

    def test_release_returns_units(self) -> None:
        limiter = InMemoryRateLimiter()
        limiter.configure("units", 3)
        rejected, window = limiter.take("units", "c", 3)
        assert rejected is None
        limiter.release("units", "c", 2, window)
        assert limiter.consume("units", "c", 2) is None
        assert limiter.consume("units", "c", 1) is not None

    def test_custom_window_retry_after(self) -> None:
        limiter = InMemoryRateLimiter()
        limiter.configure("daily", 1, window_seconds=86400)
        assert limiter.consume("daily", "u", 1) is None
        retry = limiter.consume("daily", "u", 1)
        assert retry is not None and 60 < retry <= 86400

    def test_unconfigured_or_zero_is_unlimited(self) -> None:
        limiter = InMemoryRateLimiter()
        limiter.configure("zero", 0)
        assert limiter.consume("zero", "c", 10_000) is None
        assert limiter.consume("missing", "c", 10_000) is None


class TestRedisConsume:
    def test_all_or_nothing_with_rollback(self) -> None:
        redis = _CountingRedis()
        limiter = RedisRateLimiter(redis)
        limiter.configure("units", 10)
        assert limiter.consume("units", "c", 8) is None
        assert limiter.consume("units", "c", 3) is not None
        # The rejected 3 units were rolled back.
        assert list(redis.store.values()) == [8]
        assert limiter.consume("units", "c", 2) is None
        assert list(redis.store.values()) == [10]

    def test_daily_window_key_and_ttl(self) -> None:
        redis = _CountingRedis()
        limiter = RedisRateLimiter(redis)
        limiter.configure("daily", 5, window_seconds=86400)
        assert limiter.consume("daily", "user:1", 2) is None
        (key,) = redis.store
        assert key.startswith("ioc:ratelimit:daily:user:1:")
        assert redis.expiries[key] > 86400 - 1

    def test_release(self) -> None:
        redis = _CountingRedis()
        limiter = RedisRateLimiter(redis)
        limiter.configure("units", 3)
        rejected, window = limiter.take("units", "c", 3)
        assert rejected is None
        limiter.release("units", "c", 3, window)
        assert list(redis.store.values()) == [0]

    def test_redis_outage_falls_back_to_in_memory(self) -> None:
        limiter = RedisRateLimiter(_BrokenRedis())
        limiter.configure("units", 4)
        rejected, window = limiter.take("units", "c", 4)
        assert rejected is None
        assert limiter.consume("units", "c", 1) is not None
        limiter.release("units", "c", 1, window)  # must not raise
        assert limiter.consume("units", "c", 1) is None


@pytest.mark.parametrize("units", [1, 2])
def test_redis_check_path_still_works_without_incrby(units) -> None:
    """``check`` (one unit) keeps using plain INCR, like before."""

    class _IncrOnly(_CountingRedis):
        def incr(self, key: str) -> int:
            self.store[key] = self.store.get(key, 0) + 1
            return self.store[key]

        incrby = None  # type: ignore[assignment]

    limiter = RedisRateLimiter(_IncrOnly())
    limiter.configure("r", units)
    for _ in range(units):
        assert limiter.check("r", "c") is None
    assert limiter.check("r", "c") is not None
