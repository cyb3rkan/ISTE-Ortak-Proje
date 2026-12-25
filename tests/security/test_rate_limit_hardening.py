"""
Rate-limit hardening:

* IPv6 clients are bucketed per /64, so rotating addresses inside one
  customer prefix does not reset the limits.
* The in-memory limiter forgets expired windows, so its state cannot grow
  without bound (e.g. under address rotation).
* ``POST /auth/login`` is also throttled per account, independent of the
  client address, so a distributed guesser cannot stuff one account.
"""
from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.middleware import rate_limit as rl
from ioc_enricher.web.api.middleware.rate_limit import (
    ClientIdentityResolver,
    InMemoryRateLimiter,
)
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService


def _request(peer: str, *xff: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"x-forwarded-for", v.encode()) for v in xff],
            "client": (peer, 1234),
        }
    )


class TestIPv6Bucketing:
    def test_addresses_in_one_slash64_share_an_identity(self) -> None:
        r = ClientIdentityResolver(trust_proxy=False)
        a = r.resolve(_request("2001:db8:1:2::1"))
        b = r.resolve(_request("2001:db8:1:2:ffff:ffff:ffff:fffe"))
        assert a == b

    def test_different_slash64_are_different_identities(self) -> None:
        r = ClientIdentityResolver(trust_proxy=False)
        assert r.resolve(_request("2001:db8:1:2::1")) != r.resolve(
            _request("2001:db8:1:3::1")
        )

    def test_forwarded_ipv6_client_is_bucketed_too(self) -> None:
        r = ClientIdentityResolver(trust_proxy=True, trusted_proxies=["10.0.0.0/8"])
        a = r.resolve(_request("10.0.0.2", "2001:db8:9:9::aaaa"))
        b = r.resolve(_request("10.0.0.2", "2001:db8:9:9::bbbb"))
        assert a == b

    def test_ipv4_identity_is_unchanged(self) -> None:
        r = ClientIdentityResolver(trust_proxy=False)
        assert r.resolve(_request("203.0.113.7")) == "203.0.113.7"


class TestInMemorySweep:
    def test_expired_windows_are_forgotten(self, monkeypatch: pytest.MonkeyPatch) -> None:
        now = [1000.0]
        monkeypatch.setattr(rl.time, "monotonic", lambda: now[0])
        limiter = InMemoryRateLimiter()
        limiter.configure("r", 5)
        for i in range(1000):
            limiter.check("r", f"client-{i}")
        assert len(limiter._state) == 1000

        now[0] += 3600  # every window above has long expired
        limiter.check("r", "fresh-client")
        assert len(limiter._state) == 1

    def test_live_windows_survive_a_sweep(self, monkeypatch: pytest.MonkeyPatch) -> None:
        now = [1000.0]
        monkeypatch.setattr(rl.time, "monotonic", lambda: now[0])
        limiter = InMemoryRateLimiter()
        limiter.configure("minute", 1)
        limiter.configure("day", 1, window_seconds=86_400)
        assert limiter.check("day", "p") is None
        now[0] += 3600  # the minute windows expire, the daily one does not
        limiter.check("minute", "someone")
        assert limiter.check("day", "p") is not None


_SECRET = secrets.token_hex(32)
_USER = "admin"
_PASS = "AdminStrongPass123"


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_PASS)


def _build(admin_hash: str, **overrides) -> TestClient:
    base = dict(
        user_auth_enabled=True,
        jwt_secret_key=_SECRET,
        bootstrap_admin_username=_USER,
        bootstrap_admin_password_hash=admin_hash,
        rate_limit_enabled=True,
        # Generous per-client limit: only the per-account limit can trip.
        login_rate_limit_per_minute=1000,
        login_account_rate_limit=3,
    )
    base.update(overrides)
    app = create_app(WebSettings(**base))
    app.dependency_overrides[get_enrichment_service] = lambda: FakeService()
    return TestClient(app, raise_server_exceptions=False)


def _login(client: TestClient, username: str = _USER, password: str = "wrong"):
    return client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )


class TestLoginPerAccountLimit:
    def test_account_is_throttled_independent_of_client_limit(self, admin_hash: str) -> None:
        client = _build(admin_hash)
        assert [_login(client).status_code for _ in range(3)] == [401, 401, 401]
        r = _login(client)
        assert r.status_code == 429
        assert int(r.headers["Retry-After"]) >= 1
        # Attempts are counted, not failures: the right password is refused too,
        # so the 429 never tells whether a guess was correct.
        assert _login(client, password=_PASS).status_code == 429

    def test_identifier_case_does_not_reset_the_budget(self, admin_hash: str) -> None:
        client = _build(admin_hash)
        for name in ("admin", "ADMIN", "Admin"):
            _login(client, username=name)
        assert _login(client, username="aDmIn").status_code == 429

    def test_other_accounts_are_not_affected(self, admin_hash: str) -> None:
        client = _build(admin_hash)
        for _ in range(4):
            _login(client)
        assert _login(client, username="someone-else").status_code == 401

    def test_429_does_not_reveal_whether_the_account_exists(self, admin_hash: str) -> None:
        client = _build(admin_hash, login_account_rate_limit=1)
        _login(client)
        _login(client, username="nobody")
        known, unknown = _login(client), _login(client, username="nobody")
        assert known.status_code == unknown.status_code == 429
        assert known.json()["detail"] == unknown.json()["detail"]

    def test_zero_disables_the_account_limit(self, admin_hash: str) -> None:
        client = _build(admin_hash, login_account_rate_limit=0)
        assert all(_login(client).status_code == 401 for _ in range(6))
