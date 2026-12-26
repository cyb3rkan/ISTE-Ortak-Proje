"""
The whole story on a fake clock: 50 IOCs on a free VirusTotal key, completed by
following ``summary.completion`` the way the frontend does. The real provider
class and limiter run against a fake HTTP session.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

import ioc_enricher.enricher as enricher_mod
from ioc_enricher.enricher import IOCEnricher
from ioc_enricher.providers import VirusTotalProvider, base
from ioc_enricher.utils.cache import Cache
from ioc_enricher.utils.rate_limiter import RateLimiter
from ioc_enricher.web.schemas import BatchEnrichRequest
from ioc_enricher.web.service import EnrichmentService

_IPS = [f"45.33.32.{i}" for i in range(1, 51)]
_ARGS = dict(credentials={"virustotal": "fake-user-key"}, cache_namespace="user-1-x")


class _Cfg:
    VIRUSTOTAL_API_KEY = ABUSEIPDB_API_KEY = SHODAN_API_KEY = ""
    OTX_API_KEY = GREYNOISE_API_KEY = ZEROBOUNCE_API_KEY = ""
    REQUEST_TIMEOUT = 5
    MAX_CONCURRENT_REQUESTS = 4
    IOC_DEADLINE_SECONDS = 0


@pytest.fixture()
def world(tmp_path, monkeypatch):
    class World:
        now = 1000.0
        sent: list = []
    w = World()
    w.sent = []
    start = datetime(2026, 12, 26, 9, tzinfo=timezone.utc)

    def wall():
        return start + timedelta(seconds=w.now - 1000)

    def sleep(seconds):
        w.now += seconds

    limiter = RateLimiter({}, max_wait=20, clock=lambda: w.now, sleep=sleep,
                          wall=lambda: wall().timestamp())
    monkeypatch.setattr(base, "_default_limiter", limiter)
    monkeypatch.setattr(enricher_mod, "_utc_now", wall)

    def request(method, url, **_):
        w.sent.append((w.now, url.rsplit("/", 1)[1]))
        resp = MagicMock(status_code=200, headers={})
        resp.json.return_value = {"data": {"attributes": {"last_analysis_stats": {
            "malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 30}}}}
        return resp

    monkeypatch.setattr(VirusTotalProvider, "_build_session",
                        lambda self: MagicMock(request=request))
    w.service = EnrichmentService(enricher=IOCEnricher(
        config=_Cfg, ai_enabled=False,
        cache=Cache(cache_dir=tmp_path / "c", enabled=True, clock=lambda: wall().timestamp()),
    ), batch_concurrency=3)
    return w


def _send(world, iocs):
    return world.service.enrich_batch(BatchEnrichRequest(iocs=iocs), **_ARGS)


def _pending(response):
    return [r.ioc for r in response.results if r.completion and r.completion.state == "pending"]


def _assert_window(world):
    times = [t for t, _ in world.sent]
    assert all(sum(1 for t in times if a <= t < a + 60) <= 4 for a in times)


def test_fifty_iocs_are_completed_in_about_twelve_minutes(world):
    first = _send(world, _IPS)
    pace = first.summary["completion"]
    waiting = _pending(first)
    assert len(first.results) == 50 and len(waiting) == pace["pending"] == 46
    assert pace["next_batch_size"] == 4 and 700 <= pace["estimated_seconds"] <= 740
    begun, requests = world.now, 0
    while waiting:
        world.now += pace["retry_after_seconds"]
        chunk, rest = waiting[:pace["next_batch_size"]], waiting[pace["next_batch_size"]:]
        response = _send(world, chunk)
        waiting, pace, requests = rest + _pending(response), response.summary["completion"], requests + 1
        assert requests < 30
    assert requests == 12
    assert 690 <= world.now - begun <= 780
    assert sorted(ip for _, ip in world.sent) == sorted(_IPS)      # each asked exactly once
    _assert_window(world)


def test_two_tabs_share_the_limit_and_ask_nothing_twice(world):
    response = _send(world, _IPS[:12])
    tabs = [_pending(response), _pending(response)]
    for _ in range(12):
        world.now += 30
        for i, waiting in enumerate(tabs):
            if waiting:
                tabs[i] = waiting[4:] + _pending(_send(world, waiting[:4]))
    assert tabs == [[], []]
    assert sorted(ip for _, ip in world.sent) == sorted(_IPS[:12])
    _assert_window(world)


def test_sending_the_whole_list_again_resumes(world):
    _send(world, _IPS[:10])
    world.now += 62
    again = _send(world, _IPS[:10])
    assert len(again.results) == 10 and len(_pending(again)) == 2
    assert len(world.sent) == 8
