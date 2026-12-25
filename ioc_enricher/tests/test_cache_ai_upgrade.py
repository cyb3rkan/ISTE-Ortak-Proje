"""
A cached result without an AI narrative is upgraded on a cache hit.

Results cached while the AI layer was off, rejected or rate limited used to
stay AI-less for the whole cache TTL (24 h). On a cache hit with AI enabled,
the enricher now runs only the AI step on the cached provider data — the
providers are not queried again — and stores the upgraded result. A failed
upgrade is not retried for a while, so cache hits do not wait on a failing
AI service every time.
"""
from __future__ import annotations

import dataclasses
from typing import List

import pytest

import ioc_enricher.enricher as enricher_mod
from ioc_enricher.core.analyzer import AIAnalyzer
from ioc_enricher.enricher import IOCEnricher
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import ProviderResult, ProviderStatus
from ioc_enricher.utils.cache import Cache

PROVIDER_CALLS: List[str] = []


class _FakeVT:
    SUPPORTED_IOC_TYPES = frozenset({IOCType.IPV4})

    def __init__(self, api_key: str, timeout: int = 10) -> None:
        pass

    @property
    def name(self) -> str:
        return "VirusTotal"

    def supports(self, ioc_type) -> bool:
        return ioc_type in self.SUPPORTED_IOC_TYPES

    def lookup_ip(self, ip: str) -> ProviderResult:
        PROVIDER_CALLS.append(ip)
        return ProviderResult(
            provider="VirusTotal", status=ProviderStatus.SUCCESS,
            data={"malicious_count": 3, "total_engines": 90},
        )


class _Cfg:
    VIRUSTOTAL_API_KEY = "server-vt"
    ABUSEIPDB_API_KEY = SHODAN_API_KEY = OTX_API_KEY = GREYNOISE_API_KEY = ZEROBOUNCE_API_KEY = ""
    REQUEST_TIMEOUT = 5
    MAX_CONCURRENT_REQUESTS = 2
    IOC_DEADLINE_SECONDS = 10


class _FakeAI:
    """Stands in for AIAnalyzer: offline narratives are real, AI ones flagged."""

    def __init__(self, enabled: bool, succeed: bool) -> None:
        self.enabled = enabled
        self.succeed = succeed
        self.calls = 0
        self._offline = AIAnalyzer(enabled=False)

    def offline_analysis(self, risk, ioc_type=None):
        return self._offline.offline_analysis(risk, ioc_type=ioc_type)

    def analyse(self, ioc_value, ioc_type, provider_results, risk):
        self.calls += 1
        base = self._offline.offline_analysis(risk, ioc_type=ioc_type)
        if not self.succeed:
            return base
        return dataclasses.replace(base, ai_provider="groq", summary="AI anlatısı")


@pytest.fixture()
def make(tmp_path, monkeypatch):
    PROVIDER_CALLS.clear()
    monkeypatch.setattr(enricher_mod, "VirusTotalProvider", _FakeVT)
    cache = Cache(cache_dir=tmp_path / "cache", ttl_hours=1)

    def build(ai: _FakeAI, now: List[float]) -> IOCEnricher:
        enricher = IOCEnricher(config=_Cfg, cache=cache, ai_enabled=False)
        enricher._ai = ai
        enricher._clock = lambda: now[0]
        return enricher

    return build


def _seed_offline(make, now):
    """Enrich once with AI off so the cache holds an AI-less result."""
    make(_FakeAI(enabled=False, succeed=False), now).enrich("8.8.8.8")
    PROVIDER_CALLS.clear()


def test_cache_hit_runs_only_the_ai_step_and_stores_it(make):
    now = [1000.0]
    _seed_offline(make, now)
    ai = _FakeAI(enabled=True, succeed=True)
    enricher = make(ai, now)

    first = enricher.enrich("8.8.8.8")
    assert first.from_cache is True
    assert first.ai_analysis.ai_provider == "groq"
    assert PROVIDER_CALLS == []          # providers were not queried again
    assert ai.calls == 1

    second = enricher.enrich("8.8.8.8")  # upgraded result now served from cache
    assert second.ai_analysis.ai_provider == "groq"
    assert ai.calls == 1


def test_failed_upgrade_is_not_retried_for_a_while(make):
    now = [1000.0]
    _seed_offline(make, now)
    ai = _FakeAI(enabled=True, succeed=False)
    enricher = make(ai, now)

    out = enricher.enrich("8.8.8.8")
    assert out.ai_analysis.ai_provider == "none"
    enricher.enrich("8.8.8.8")
    assert ai.calls == 1                 # within the back-off window

    now[0] += IOCEnricher.AI_UPGRADE_RETRY_SECONDS + 1
    ai.succeed = True
    assert enricher.enrich("8.8.8.8").ai_analysis.ai_provider == "groq"
    assert ai.calls == 2


def test_ai_disabled_keeps_the_offline_narrative(make):
    now = [1000.0]
    _seed_offline(make, now)
    ai = _FakeAI(enabled=False, succeed=True)
    out = make(ai, now).enrich("8.8.8.8")
    # Unchanged behaviour: no narrative, or the rebuilt offline one.
    assert out.ai_analysis is None or out.ai_analysis.ai_provider == "none"
    assert ai.calls == 0


def test_a_cached_ai_narrative_is_kept_as_is(make):
    now = [1000.0]
    ai = _FakeAI(enabled=True, succeed=True)
    enricher = make(ai, now)
    enricher.enrich("8.8.8.8")           # fresh: AI runs once
    assert ai.calls == 1
    enricher.enrich("8.8.8.8")           # cache hit with an AI narrative
    assert ai.calls == 1


def test_failed_ai_on_a_fresh_result_starts_the_back_off(make):
    """The first cache hit right after a failed AI call must not wait for it again."""
    now = [1000.0]
    ai = _FakeAI(enabled=True, succeed=False)
    enricher = make(ai, now)
    enricher.enrich("8.8.8.8")           # fresh: AI tried once and failed
    assert ai.calls == 1

    hit = enricher.enrich("8.8.8.8")
    assert hit.from_cache is True
    assert hit.ai_analysis.ai_provider == "none"
    assert ai.calls == 1                 # served from the cache, no AI call

    now[0] += IOCEnricher.AI_UPGRADE_RETRY_SECONDS + 1
    ai.succeed = True
    assert enricher.enrich("8.8.8.8").ai_analysis.ai_provider == "groq"
    assert ai.calls == 2


def test_a_successful_fresh_retry_clears_the_back_off(make):
    now = [1000.0]
    ai = _FakeAI(enabled=True, succeed=False)
    enricher = make(ai, now)
    enricher.enrich("8.8.8.8")
    ai.succeed = True
    enricher._cache.clear()
    enricher.enrich("8.8.8.8")           # fresh again, AI works now
    assert enricher._ai_upgrade_blocked_until == {}
