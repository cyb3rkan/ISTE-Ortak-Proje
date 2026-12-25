"""A refund goes back to the window it was charged in, never into a later one."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from ioc_enricher.web.api.middleware import rate_limit as rl

ROUTES = {rl.IOC_UNITS_ROUTE_KEY: 60.0, rl.IOC_DAILY_ROUTE_KEY: 86_400.0}


class _FakeRedis:
    """The few commands the limiter uses, without key expiry."""

    def __init__(self):
        self.data, self.ttls, self.down = {}, {}, False

    def incrby(self, key, n):
        if self.down:
            raise ConnectionError("down")
        self.data[key] = self.data.get(key, 0) + n
        return self.data[key]

    def incr(self, key):
        return self.incrby(key, 1)

    def decrby(self, key, n):
        return self.incrby(key, -n)

    def expire(self, key, seconds):
        self.ttls[key] = seconds

    def ttl(self, key):
        return self.ttls.get(key, -1)


@pytest.fixture
def clock(monkeypatch):
    now = SimpleNamespace(value=1_000_000.0)
    monkeypatch.setattr(rl, "time", SimpleNamespace(
        time=lambda: now.value, monotonic=lambda: now.value))
    return now


@pytest.fixture(params=["memory", "redis", "redis-down"])
def limiter(request, clock):
    if request.param == "memory":
        made = rl.InMemoryRateLimiter()
    else:
        client = _FakeRedis()
        client.down = request.param == "redis-down"
        made = rl.RedisRateLimiter(client)
    for route, window in ROUTES.items():
        made.configure(route, 5, window_seconds=window)
    return made


def _request(limiter):
    return SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(rate_limiter=limiter)),
        state=SimpleNamespace(rate_limit_client_id="1.2.3.4"),
        client=None, url=SimpleNamespace(path="/x"),
    )


def _left(limiter, route, client):
    """Units that still fit, taking them."""
    return sum(limiter.consume(route, client, 1) is None for _ in range(10))


def test_a_refund_in_the_same_window_is_available_again(limiter):
    request = _request(limiter)
    assert rl.charge_ioc_units(request, 5, "me") is None
    rl.refund_ioc_units(request, 2, "me")
    assert _left(limiter, rl.IOC_UNITS_ROUTE_KEY, "1.2.3.4") == 2
    assert _left(limiter, rl.IOC_DAILY_ROUTE_KEY, "me") == 2


def test_a_late_refund_does_not_enlarge_the_next_minute(limiter, clock):
    slow = _request(limiter)
    assert rl.charge_ioc_units(slow, 3, "me") is None
    clock.value += 61
    assert rl.charge_ioc_units(_request(limiter), 1, "other") is None  # opens the next window
    rl.refund_ioc_units(slow, 3, "me")
    assert _left(limiter, rl.IOC_UNITS_ROUTE_KEY, "1.2.3.4") == 4
    # The day has not rolled: the daily quota gets its units back.
    assert _left(limiter, rl.IOC_DAILY_ROUTE_KEY, "me") == 5


def test_a_refund_cannot_exceed_the_charge_or_be_repeated(limiter):
    request = _request(limiter)
    assert rl.charge_ioc_units(_request(limiter), 3, "me") is None
    assert rl.charge_ioc_units(request, 1, "me") is None
    rl.refund_ioc_units(request, 4, "me")
    rl.refund_ioc_units(request, 4, "me")
    assert _left(limiter, rl.IOC_UNITS_ROUTE_KEY, "1.2.3.4") == 2


def test_a_refund_without_a_charge_does_nothing(limiter):
    assert rl.charge_ioc_units(_request(limiter), 5, "me") is None
    rl.refund_ioc_units(_request(limiter), 5, "me")
    assert _left(limiter, rl.IOC_UNITS_ROUTE_KEY, "1.2.3.4") == 0


def test_a_refused_daily_charge_returns_the_minute_units(limiter):
    assert rl.charge_ioc_units(_request(limiter), 4, "me") is None
    other = _request(limiter)
    other.state.rate_limit_client_id = "5.6.7.8"
    assert rl.charge_ioc_units(other, 2, "me").status_code == 429
    assert _left(limiter, rl.IOC_UNITS_ROUTE_KEY, "5.6.7.8") == 5
