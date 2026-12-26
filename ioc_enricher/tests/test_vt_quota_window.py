"""
VirusTotal pacing: at most 4 requests in any 60 seconds per key, the daily
quota told apart from the minute limit, and failures classified for the later
completion of a result. Fake clocks and fake HTTP answers only.
"""
from __future__ import annotations

import threading
from unittest.mock import MagicMock

import pytest
import requests

from ioc_enricher.models import ProviderStatus
from ioc_enricher.providers import VirusTotalProvider, ZeroBounceProvider
from ioc_enricher.utils.rate_limiter import RateLimiter

_IP = "203.0.113.7"
_NOON = 1_800_014_400.0 // 86_400 * 86_400 + 43_200  # 12:00 UTC


class _Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def wall(self) -> float:
        return _NOON + (self.now - 1000.0)

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _limiter(clock, limits=None, max_wait=0.0):
    return RateLimiter(limits, max_wait=max_wait, clock=clock, sleep=clock.sleep, wall=clock.wall)


def _resp(status, body=None, headers=None):
    resp = MagicMock()
    resp.status_code = status
    resp.headers = dict(headers or {})
    resp.json.return_value = {} if body is None else body
    return resp


def _quota():
    return _resp(429, {"error": {"code": "QuotaExceededError", "message": "x"}})


def _vt(clock, *answers, limiter=None):
    provider = VirusTotalProvider(api_key="fake-vt-key", rate_limiter=limiter or _limiter(clock, {}))
    provider._clock = clock
    provider._session.request = MagicMock(side_effect=list(answers))
    return provider


# --- the window -----------------------------------------------------------

def test_never_more_than_four_in_any_sixty_seconds():
    clock = _Clock()
    limiter = _limiter(clock, {})
    sent = []
    for _ in range(300):
        if limiter.wait("VirusTotal"):
            sent.append(clock.now)
        clock.now += 1
    assert len(sent) >= 16
    for start in sent:
        assert sum(1 for t in sent if start <= t < start + 60) <= 4


def test_the_window_holds_under_concurrency():
    clock = _Clock()
    limiter = _limiter(clock, {})
    barrier, granted = threading.Barrier(20), []

    def caller():
        barrier.wait()
        granted.append(limiter.wait("VirusTotal"))

    threads = [threading.Thread(target=caller) for _ in range(20)]
    [t.start() for t in threads]
    [t.join(5) for t in threads]
    assert granted.count(True) == 4


def test_retry_after_tells_when_slots_open_without_taking_one():
    clock = _Clock()
    limiter = _limiter(clock, {})
    assert limiter.retry_after("VirusTotal") == 0
    for _ in range(4):
        limiter.wait("VirusTotal")
        clock.now += 5
    one = limiter.retry_after("VirusTotal")
    four = limiter.retry_after("VirusTotal", slots=4)
    assert 40 <= one <= 42 and 55 <= four <= 57
    clock.now += four
    assert [limiter.wait("VirusTotal") for _ in range(5)] == [True] * 4 + [False]


def test_a_paid_key_limit_replaces_the_window_size():
    clock = _Clock()
    limiter = _limiter(clock, {"VirusTotal": (500, 10)})
    assert all(limiter.wait("VirusTotal") for _ in range(10))
    assert limiter.requests_per_minute("VirusTotal") == 500


# --- daily quota ----------------------------------------------------------

def test_one_quota_answer_is_the_minute_limit():
    clock = _Clock()
    provider = _vt(clock, _quota())
    assert provider.lookup_ip(_IP).status == ProviderStatus.RATE_LIMITED
    assert provider.slot_state() == (pytest.approx(60, abs=2), False)


def test_a_second_quota_answer_after_the_pause_is_the_daily_quota():
    clock = _Clock()
    provider = _vt(clock, _quota(), _quota(), _resp(404))
    provider.lookup_ip(_IP)
    clock.now += 61
    provider.lookup_ip(_IP)
    wait, daily = provider.slot_state()
    assert daily is True and wait == pytest.approx(3600)
    clock.now += 3601
    assert provider.lookup_ip(_IP).status == ProviderStatus.NOT_FOUND
    assert provider.slot_state()[1] is False


def test_only_one_probe_goes_out_after_a_quota_pause():
    clock = _Clock()
    limiter = _limiter(clock, {})
    limiter.quota_backoff("VirusTotal")
    clock.now += 61
    assert [limiter.wait("VirusTotal") for _ in range(3)] == [True, False, False]


def test_the_daily_pause_ends_at_midnight_utc():
    clock = _Clock()
    clock.now += 43_200 - 600  # 23:50 UTC
    limiter = _limiter(clock, {})
    limiter.quota_backoff("VirusTotal")
    clock.now += 61
    assert limiter.wait("VirusTotal")
    limiter.quota_backoff("VirusTotal")
    assert 530 < limiter.retry_after("VirusTotal") < 560


def test_parallel_quota_answers_are_one_strike():
    clock = _Clock()
    limiter = _limiter(clock, {})
    for _ in range(4):
        limiter.quota_backoff("VirusTotal")
        clock.now += 1
    assert limiter.slot_state("VirusTotal")[1] is False


# --- failure kinds --------------------------------------------------------

@pytest.mark.parametrize("answer, kind", [
    (_resp(500), "temporary"), (_resp(503), "temporary"),
    (requests.exceptions.ReadTimeout("slow"), "temporary"),
    (requests.exceptions.ConnectionError("reset"), "temporary"),
    (_resp(401), "key_rejected"), (_resp(403), "key_rejected"),
    (_resp(400), None), (_resp(429), None), (_resp(404), None),
])
def test_failures_are_classified(answer, kind):
    assert _vt(_Clock(), answer).lookup_ip(_IP).failure == kind


def test_a_request_that_was_never_sent_is_marked():
    from ioc_enricher.providers.base import call_deadline
    clock = _Clock()
    provider = _vt(clock)
    with call_deadline(clock.now - 1):
        assert provider.lookup_ip(_IP).failure == "not_sent"


def test_zerobounce_key_error_in_a_200_is_a_rejected_key():
    provider = ZeroBounceProvider(api_key="fake-zb", rate_limiter=_limiter(_Clock(), {}))
    provider._session.request = MagicMock(return_value=_resp(200, {"error": "Invalid API key"}))
    assert provider.lookup_email("a@example.test").failure == "key_rejected"


def test_virustotal_has_no_hidden_http_retries():
    # A retry inside urllib3 would not pass the limiter.
    provider = _vt(_Clock())
    assert provider._session.get_adapter("https://www.virustotal.com").max_retries.total == 0
