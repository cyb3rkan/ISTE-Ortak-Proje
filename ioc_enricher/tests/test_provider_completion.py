"""
Missing provider answers are completed by sending the same request again.

Design: docs/superpowers/specs/2026-12-26-provider-completion-design.md.
Scripted fake providers and fake clocks; nothing reaches the network.
"""
from __future__ import annotations

import dataclasses
import threading
from datetime import datetime, timedelta, timezone

import pytest

import ioc_enricher.enricher as enricher_mod
from ioc_enricher.core import completion
from ioc_enricher.core.analyzer import AIAnalyzer
from ioc_enricher.enricher import IOCEnricher, LookupNotAllowedError
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import ProviderResult, ProviderStatus
from ioc_enricher.utils.cache import Cache

_IP = "203.0.113.7"
_NS = "user-1-abc"
S = ProviderStatus


def _answer(malicious=20):
    return dict(status=S.SUCCESS, data={"malicious_count": malicious, "suspicious_count": 0,
                                        "harmless_count": 70, "total_engines": 90})


LIMITED = dict(status=S.RATE_LIMITED, error="limit")
SLOW = dict(status=S.TIMEOUT, error="slow", failure="temporary")
REJECTED = dict(status=S.ERROR, error="HTTP 401", failure="key_rejected")


class World:
    """Shared state of the fake providers, clocks and AI of one test."""

    def __init__(self):
        self.now = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)
        self.script = {"VirusTotal": [], "AbuseIPDB": []}
        self.calls = {"VirusTotal": 0, "AbuseIPDB": 0}
        self.slot = (0.0, False)
        self.gate = None
        self.ai_calls = 0

    def later(self, **delta):
        self.now += timedelta(**delta)


def _provider_class(world, provider_name):
    class Fake:
        SUPPORTED_IOC_TYPES = frozenset({IOCType.IPV4})
        name = provider_name

        def __init__(self, api_key, timeout=10):
            pass

        def supports(self, ioc_type):
            return ioc_type in self.SUPPORTED_IOC_TYPES

        def slot_state(self):
            return world.slot if provider_name == "VirusTotal" else (0.0, False)

        def lookup_ip(self, ip):
            world.calls[provider_name] += 1
            if world.gate is not None:
                world.gate.wait(5)
            script = world.script[provider_name]
            answer = script.pop(0) if script else dict(
                status=S.SUCCESS, data={"abuse_confidence_score": 0, "total_reports": 0})
            return ProviderResult(provider=provider_name, timestamp=world.now, **answer)
    return Fake


class _Cfg:
    VIRUSTOTAL_API_KEY = ABUSEIPDB_API_KEY = "fake"
    SHODAN_API_KEY = OTX_API_KEY = GREYNOISE_API_KEY = ZEROBOUNCE_API_KEY = ""
    REQUEST_TIMEOUT = 5
    MAX_CONCURRENT_REQUESTS = 4
    IOC_DEADLINE_SECONDS = 10


class _AI:
    enabled = True

    def __init__(self, world):
        self.world = world
        self.offline = AIAnalyzer(enabled=False)

    def offline_analysis(self, risk, ioc_type=None):
        return self.offline.offline_analysis(risk, ioc_type=ioc_type)

    def analyse(self, value, ioc_type, results, risk):
        self.world.ai_calls += 1
        return dataclasses.replace(
            self.offline_analysis(risk, ioc_type), ai_provider="groq", summary=f"AI:{risk.score}")


@pytest.fixture()
def world():
    return World()


@pytest.fixture()
def make(world, tmp_path, monkeypatch):
    monkeypatch.setattr(enricher_mod, "VirusTotalProvider", _provider_class(world, "VirusTotal"))
    monkeypatch.setattr(enricher_mod, "AbuseIPDBProvider", _provider_class(world, "AbuseIPDB"))
    monkeypatch.setattr(enricher_mod, "_utc_now", lambda: world.now)

    def build(ai=False, enabled=True):
        cache = Cache(cache_dir=tmp_path / "c", ttl_hours=24, enabled=enabled,
                      clock=lambda: world.now.timestamp())
        enricher = IOCEnricher(config=_Cfg, cache=cache, ai_enabled=False)
        if ai:
            enricher._ai = _AI(world)
        return enricher
    return build


def _vt(result):
    return result.provider_results["VirusTotal"]


@pytest.mark.parametrize("first", [LIMITED, SLOW])
def test_only_the_missing_provider_is_asked_again(make, world, first):
    world.script["VirusTotal"] = [first, _answer()]
    enricher = make()
    before = enricher.enrich(_IP, cache_namespace=_NS)
    assert before.completion.state == "pending" and before.completion.retryable
    world.later(minutes=2)
    after = enricher.enrich(_IP, cache_namespace=_NS)
    assert world.calls == {"VirusTotal": 2, "AbuseIPDB": 1}
    assert after.completion is None and after.from_cache
    assert after.risk_score.score > before.risk_score.score
    enricher.enrich(_IP, cache_namespace=_NS)
    assert world.calls["VirusTotal"] == 2


def test_nothing_is_asked_before_it_is_due(make, world):
    world.script["VirusTotal"] = [LIMITED, _answer()]
    enricher = make()
    enricher.enrich(_IP)
    world.slot = (45.2, False)
    result = enricher.enrich(_IP)
    assert world.calls["VirusTotal"] == 1
    assert result.completion.retry_after_seconds == 46
    assert result.completion.providers[0].reason == "minute_limit"


def test_completion_does_not_extend_the_entry(make, world):
    world.script["VirusTotal"] = [LIMITED, _answer()]
    enricher = make()
    enricher.enrich(_IP, cache_namespace=_NS)
    world.later(hours=23)
    assert enricher.enrich(_IP, cache_namespace=_NS).completion is None
    world.later(minutes=59)
    assert enricher.has_cached(_IP, _NS)
    world.later(minutes=2)
    assert not enricher.has_cached(_IP, _NS)


def test_three_temporary_failures_end_the_attempts(make, world):
    world.script["VirusTotal"] = [SLOW] * 5
    enricher = make()
    enricher.enrich(_IP)
    for _ in range(4):
        world.later(minutes=2)
        result = enricher.enrich(_IP)
    item = result.completion.providers[0]
    assert world.calls["VirusTotal"] == 3
    assert (result.completion.state, item.reason, item.attempts) == ("failed", "attempts_exhausted", 3)
    assert result.completion.retryable is False and result.completion.retry_after_seconds is None


def test_reloading_quickly_does_not_burn_the_attempts(make, world):
    world.script["VirusTotal"] = [SLOW] * 5
    enricher = make()
    for _ in range(5):
        result = enricher.enrich(_IP)
    assert world.calls["VirusTotal"] == 1
    assert result.completion.retry_after_seconds == 60


def test_rate_limits_are_not_attempts(make, world):
    world.script["VirusTotal"] = [SLOW] + [LIMITED] * 4 + [_answer()]
    enricher = make()
    enricher.enrich(_IP)
    for _ in range(5):
        world.later(minutes=2)
        result = enricher.enrich(_IP)
    assert result.completion is None


def test_a_rejected_key_is_not_asked_again(make, world):
    world.script["VirusTotal"] = [REJECTED, _answer()]
    enricher = make()
    enricher.enrich(_IP)
    world.later(hours=2)
    result = enricher.enrich(_IP)
    assert world.calls["VirusTotal"] == 1
    assert result.completion.providers[0].reason == "key_rejected"


def test_ai_runs_once_after_the_last_answer(make, world):
    world.script["VirusTotal"] = [LIMITED, _answer()]
    enricher = make(ai=True)
    first = enricher.enrich(_IP)
    assert world.ai_calls == 0 and first.ai_analysis.ai_provider == "none"
    second = enricher.enrich(_IP)
    assert world.ai_calls == 1 and second.ai_analysis.summary == f"AI:{second.risk_score.score}"
    enricher.enrich(_IP)
    assert world.ai_calls == 1


def test_daily_quota_does_not_hold_the_ai_back_and_its_text_is_replaced(make, world):
    world.slot = (3600.0, True)
    world.script["VirusTotal"] = [LIMITED, _answer()]
    enricher = make(ai=True)
    first = enricher.enrich(_IP)
    assert first.completion.providers[0].reason == "daily_quota" and world.ai_calls == 1
    world.slot = (0.0, False)
    second = enricher.enrich(_IP)
    assert second.risk_score.score != first.risk_score.score
    assert second.ai_analysis.summary == f"AI:{second.risk_score.score}"


def test_an_old_ai_text_never_survives_new_data(make, world):
    world.slot = (3600.0, True)
    world.script["VirusTotal"] = [LIMITED, _answer()]
    make(ai=True).enrich(_IP)
    world.slot = (0.0, False)
    result = make(ai=False).enrich(_IP)       # the AI is off by now
    assert result.ai_analysis.ai_provider == "none"


def test_refresh_asks_everybody_and_stores_the_result(make, world):
    world.script["VirusTotal"] = [_answer(1), LIMITED, _answer(30)]
    enricher = make()
    enricher.enrich(_IP)
    world.later(hours=1)
    fresh = enricher.enrich(_IP, refresh=True)
    assert not fresh.from_cache and fresh.completion.state == "pending"
    assert world.calls == {"VirusTotal": 2, "AbuseIPDB": 2}
    assert _vt(enricher.enrich(_IP)).data["malicious_count"] == 30
    assert world.calls["AbuseIPDB"] == 2


def test_without_the_cache_nothing_is_stored_or_retryable(make, world):
    world.script["VirusTotal"] = [LIMITED]
    enricher = make()
    result = enricher.enrich(_IP, use_cache=False, cache_namespace=_NS)
    assert result.completion.retryable is False and result.completion.retry_after_seconds is None
    assert not enricher.has_cached(_IP, _NS)


def test_two_tabs_complete_an_entry_with_one_request(make, world):
    world.script["VirusTotal"] = [LIMITED, _answer(), LIMITED]
    enricher = make()
    enricher.enrich(_IP)
    world.gate = threading.Event()
    out = []
    tabs = [threading.Thread(target=lambda: out.append(enricher.enrich(_IP))) for _ in range(2)]
    [t.start() for t in tabs]
    world.gate.set()
    [t.join(10) for t in tabs]
    assert world.calls["VirusTotal"] == 2
    assert [r.completion for r in out] == [None, None]
    assert len(enricher._entry_locks) == 0


def test_a_refresh_does_not_overwrite_an_answer_that_came_meanwhile(make, world):
    world.script["VirusTotal"] = [LIMITED, _answer(33), LIMITED]
    enricher = make()
    enricher.enrich(_IP)
    asked_at = world.now
    world.later(seconds=30)
    enricher.enrich(_IP)                      # the other tab completes it
    ioc = enricher_mod.IOCValidator.validate(_IP)[0]
    result = enricher._look_up(ioc, {}, False, cache_key=_IP, newer_than=asked_at)
    assert _vt(result).data["malicious_count"] == 33 and result.completion is None


def test_lookup_needs_permission_only_when_the_entry_is_gone(make, world):
    enricher = make()
    with pytest.raises(LookupNotAllowedError):
        enricher.enrich(_IP, cache_namespace=_NS, allow_lookup=lambda: False)
    assert world.calls["VirusTotal"] == 0
    enricher.enrich(_IP, cache_namespace=_NS, allow_lookup=lambda: True)
    enricher.enrich(_IP, cache_namespace=_NS, allow_lookup=lambda: False)


def test_a_cache_entry_belongs_to_its_caller(make):
    enricher = make()
    enricher.enrich(_IP, cache_namespace=_NS)
    enricher.enrich(_IP)                      # the shared cache
    assert enricher.has_cached("203.0.113[.]7", _NS)
    assert not enricher.has_cached(_IP, "user-2-abc")
    assert not enricher.has_cached(_IP, None)
    assert not enricher.has_cached("not an ioc", _NS)


@pytest.mark.parametrize("status, error, expected", [
    (S.TIMEOUT, "x", ("pending", "temporary_error")),
    (S.ERROR, "HTTP 401", ("failed", "key_rejected")),
    (S.ERROR, "HTTP 400", ("failed", "provider_error")),
])
def test_entries_from_before_failure_kinds_are_understood(status, error, expected):
    assert completion.missing_state(ProviderResult("X", status, error=error)) == expected


def test_batch_summary():
    def pending(reason="minute_limit", wait=52):
        return completion.Completion("pending", True, wait, [
            completion.ProviderCompletion("VirusTotal", "pending", reason, wait, 0, 3)])
    full = completion.summarise([pending()] * 46 + [None] * 4, 4, 52)
    assert full == {"pending": 46, "failed": 0, "daily_quota": 0, "next_batch_size": 4,
                    "retry_after_seconds": 52, "estimated_seconds": 712}
    done = completion.summarise([None] * 4, 4, 58.3)
    assert (done["retry_after_seconds"], done["estimated_seconds"]) == (59, 0)
    assert completion.summarise([None], 10, 0)["retry_after_seconds"] == 20
    daily = completion.summarise([pending("daily_quota", 3600)], 4, 3600)
    assert (daily["daily_quota"], daily["estimated_seconds"]) == (1, None)
