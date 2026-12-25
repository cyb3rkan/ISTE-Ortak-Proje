"""
Provider rate limits are per API key, not per provider name.

Strict own-key mode runs every user's lookups on that user's own provider key,
and provider quotas (VirusTotal's 4/min, a 429 with Retry-After) belong to a
key. One process-wide bucket per provider let one user's exhausted quota or
429 pause the provider for every other user. Each key now has its own bucket,
identified by a keyed digest — the key itself is never stored or logged.

A fake clock and fake sleep keep the tests deterministic.
"""
from __future__ import annotations

import logging
from unittest.mock import MagicMock

from ioc_enricher.models import IOCType, ProviderResult, ProviderStatus
from ioc_enricher.providers import base
from ioc_enricher.utils import rate_limiter

_KEY_A = "per-key-test-aaaaaaaaaaaaaaaa"
_KEY_B = "per-key-test-bbbbbbbbbbbbbbbb"
_IP = "203.0.113.7"


class _Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now
        self.slept: list = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _resp(status: int, headers=None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status
    resp.headers = dict(headers or {})
    resp.json.return_value = {"ok": True}
    resp.text = '{"ok": true}'
    return resp


class _Probe(base.BaseProvider):
    """Minimal provider: every lookup is one ``_request``."""

    SUPPORTED_IOC_TYPES = frozenset({IOCType.IPV4})

    @property
    def name(self) -> str:
        return "Probe"

    def _get_headers(self):
        return {}

    def lookup_ip(self, ip: str) -> ProviderResult:
        return self._request("GET", f"https://probe.example.test/{ip}")


def _probe(api_key: str, limiter, clock: _Clock, *responses) -> _Probe:
    provider = _Probe(api_key=api_key, timeout=5, rate_limiter=limiter)
    provider._clock = clock
    provider._circuit = base._CircuitState(clock=clock)
    provider._session.request = MagicMock(side_effect=list(responses))
    return provider


def _limiter(clock: _Clock, limits=None, max_wait: float = 0.0):
    return rate_limiter.RateLimiter(
        limits or {"Probe": (4, 1)}, max_wait=max_wait, clock=clock, sleep=clock.sleep
    )


class TestProviderBucketsPerKey:

    def test_a_429_on_one_key_does_not_pause_another_key(self):
        clock = _Clock()
        limiter = _limiter(clock, {"Probe": (6000, 1000)})
        user_a = _probe(_KEY_A, limiter, clock, _resp(429, {"Retry-After": "600"}))
        user_b = _probe(_KEY_B, limiter, clock, _resp(200))

        assert user_a.lookup_ip(_IP).status == ProviderStatus.RATE_LIMITED
        result = user_b.lookup_ip(_IP)

        assert result.status == ProviderStatus.SUCCESS
        assert user_b._session.request.call_count == 1

    def test_one_key_using_up_its_quota_leaves_another_key_its_own(self):
        clock = _Clock()
        limiter = _limiter(clock, {"Probe": (4, 1)}, max_wait=0.0)
        user_a = _probe(_KEY_A, limiter, clock, _resp(200), _resp(200))
        user_b = _probe(_KEY_B, limiter, clock, _resp(200))

        assert user_a.lookup_ip(_IP).status == ProviderStatus.SUCCESS
        # A's single-token burst is spent: its next call is refused unsent.
        assert user_a.lookup_ip(_IP).status == ProviderStatus.RATE_LIMITED
        # B has its own bucket.
        assert user_b.lookup_ip(_IP).status == ProviderStatus.SUCCESS
        assert clock.slept == []

    def test_instances_with_the_same_key_share_one_bucket(self):
        # Each own-key request builds fresh provider instances: the quota and
        # a 429 pause must still follow the key across them.
        clock = _Clock()
        limiter = _limiter(clock, {"Probe": (6000, 1000)})
        first = _probe(_KEY_A, limiter, clock, _resp(429, {"Retry-After": "600"}))
        second = _probe(_KEY_A, limiter, clock, _resp(200))

        assert first.lookup_ip(_IP).status == ProviderStatus.RATE_LIMITED
        assert second.lookup_ip(_IP).status == ProviderStatus.RATE_LIMITED
        assert second._session.request.call_count == 0

    def test_the_429_result_keeps_its_shape(self):
        clock = _Clock()
        limiter = _limiter(clock, {"Probe": (6000, 1000)})
        provider = _probe(_KEY_A, limiter, clock, _resp(429, {"Retry-After": "120"}))

        result = provider.lookup_ip(_IP)

        assert result.provider == "Probe"
        assert result.status == ProviderStatus.RATE_LIMITED
        assert result.error == "Rate limit exceeded (HTTP 429); Probe paused for 120s."


class TestLimiterPerCredential:

    def test_backoff_is_per_credential(self):
        clock = _Clock()
        limiter = _limiter(clock, {"P": (6000, 1000)})
        a = rate_limiter.credential_id(_KEY_A)
        b = rate_limiter.credential_id(_KEY_B)

        limiter.backoff("P", 600, credential=a)

        assert limiter.wait("P", credential=a) is False
        assert limiter.wait("P", credential=b) is True

    def test_limits_are_looked_up_by_provider_name(self):
        clock = _Clock()
        limiter = _limiter(clock, {"P": (4, 2)})
        a = rate_limiter.credential_id(_KEY_A)

        assert limiter.wait("P", credential=a) is True
        assert limiter.wait("P", credential=a) is True
        assert limiter.wait("P", credential=a) is False  # burst of 2, no wait budget

    def test_no_credential_keeps_the_provider_wide_bucket(self):
        clock = _Clock()
        limiter = _limiter(clock, {"P": (4, 1)})

        assert limiter.wait("P") is True
        assert limiter.wait("P") is False

    def test_credential_id_is_a_digest_never_the_key(self):
        ident = rate_limiter.credential_id(_KEY_A)

        assert ident and _KEY_A not in ident
        assert rate_limiter.credential_id(_KEY_A) == ident
        assert rate_limiter.credential_id(_KEY_B) != ident
        assert rate_limiter.credential_id("") is None

    def test_the_key_never_reaches_the_limiter_or_its_log(self, caplog):
        clock = _Clock()
        limiter = _limiter(clock, {"Probe": (6000, 1000)})
        provider = _probe(_KEY_A, limiter, clock, _resp(429, {"Retry-After": "60"}))

        with caplog.at_level(logging.DEBUG):
            provider.lookup_ip(_IP)

        assert _KEY_A not in repr(limiter._buckets)
        assert _KEY_A not in caplog.text


class TestIdleBucketEviction:

    def test_buckets_back_at_full_capacity_are_dropped(self):
        clock = _Clock()
        limiter = _limiter(clock, {"P": (60, 1)})
        for n in range(50):
            limiter.wait("P", credential=rate_limiter.credential_id(f"key-{n:04d}-xxxxxxxx"))
        assert limiter.bucket_count() == 50

        clock.now += rate_limiter.BUCKET_SWEEP_SECONDS + 1  # all refilled long ago
        limiter.wait("P", credential=rate_limiter.credential_id("one-more-key-xxxxxxxx"))

        assert limiter.bucket_count() == 1

    def test_a_paused_bucket_is_kept_until_its_pause_ends(self):
        clock = _Clock()
        limiter = _limiter(clock, {"P": (60, 1)})
        paused = rate_limiter.credential_id(_KEY_A)
        limiter.backoff("P", 3600, credential=paused)

        clock.now += rate_limiter.BUCKET_SWEEP_SECONDS + 1
        limiter.wait("P", credential=rate_limiter.credential_id(_KEY_B))

        assert limiter.wait("P", credential=paused) is False

    def test_the_number_of_buckets_is_capped(self):
        clock = _Clock()
        limiter = rate_limiter.RateLimiter(
            {"P": (60, 1)}, max_wait=0.0, clock=clock, sleep=clock.sleep, max_buckets=10,
        )
        for n in range(25):
            limiter.wait("P", credential=rate_limiter.credential_id(f"key-{n:04d}-xxxxxxxx"))

        assert limiter.bucket_count() <= 10
