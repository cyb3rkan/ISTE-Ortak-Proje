"""A stranger's guesses must not lock the owner out of a browser they use."""
from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.security import device_cookie as dc
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

SECRET = secrets.token_hex(32)
USER, PASS = "admin", "AdminStrongPass123"


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(PASS)


@pytest.fixture
def app(admin_hash):
    return create_app(WebSettings(
        user_auth_enabled=True, jwt_secret_key=SECRET, bootstrap_admin_username=USER,
        bootstrap_admin_password_hash=admin_hash, rate_limit_enabled=True,
        login_rate_limit_per_minute=1000, login_account_rate_limit=3,
    ))


def _login(client, password="wrong", username=USER):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


def _browser(app):
    return TestClient(app, raise_server_exceptions=False)


def test_the_owner_signs_in_while_a_stranger_exhausts_the_account(app):
    owner, stranger = _browser(app), _browser(app)
    assert _login(owner, PASS).status_code == 200
    assert owner.cookies.get(dc.DEVICE_COOKIE_NAME)
    while _login(stranger).status_code != 429:
        pass
    assert _login(_browser(app), PASS).status_code == 429  # an unknown browser still waits
    assert _login(owner, PASS).status_code == 200


def test_a_known_device_is_limited_too_and_costs_others_nothing(app):
    owner = _browser(app)
    assert _login(owner, PASS).status_code == 200
    assert [_login(owner).status_code for _ in range(4)] == [401, 401, 401, 429]
    assert _login(owner, PASS).status_code == 429
    assert _login(_browser(app)).status_code == 401


def test_a_failed_login_gives_no_cookie(app):
    r = _login(_browser(app))
    assert r.status_code == 401
    assert dc.DEVICE_COOKIE_NAME not in " ".join(r.headers.get_list("set-cookie"))


def test_the_cookie_is_protected_and_names_nobody(app):
    r = _login(_browser(app), PASS)
    cookie = next(c for c in r.headers.get_list("set-cookie") if c.startswith(dc.DEVICE_COOKIE_NAME))
    assert "httponly" in cookie.lower() and "samesite=lax" in cookie.lower()
    assert "path=/api/v1/auth" in cookie.lower()
    assert USER not in cookie and dc.identifier_digest(USER) not in cookie


def test_the_cookie_opens_no_session(app):
    owner = _browser(app)
    _login(owner, PASS)
    other = _browser(app)
    other.cookies.set(dc.DEVICE_COOKIE_NAME, owner.cookies.get(dc.DEVICE_COOKIE_NAME))
    assert other.get("/api/v1/auth/me").status_code == 401
    assert _login(other).status_code == 401


class _Request:
    def __init__(self, value):
        self.cookies = {dc.DEVICE_COOKIE_NAME: value}


def _cookie(names=(USER, "me@example.org"), secret=SECRET):
    from starlette.responses import Response
    response = Response()
    dc.remember_device(response, WebSettings(), secret, names)
    return response.headers["set-cookie"].split(";")[0].split("=", 1)[1]


def test_the_cookie_is_bound_to_its_account_names_and_secret():
    value = _cookie()
    device = value.split(".")[0]
    assert dc.known_device(_Request(value), SECRET, "Admin") == device
    assert dc.known_device(_Request(value), SECRET, "ME@example.org") == device
    assert dc.known_device(_Request(value), SECRET, "someone-else") is None
    assert dc.known_device(_Request(value), SECRET + "x", USER) is None


def test_a_forged_or_expired_cookie_is_ignored(monkeypatch):
    value = _cookie()
    device, expires, *macs = value.split(".")
    forged = ".".join([device, str(int(expires) + 1), *macs])
    renamed = ".".join(["0" * 32, expires, *macs])
    for bad in (forged, renamed, "", ".", "a.b.c", f"{device}.{expires}", "é.1.2",
                f"{device}.²³.{macs[0]}", "a." + "9" * 400 + ".b", "x" * 5000):
        assert dc.known_device(_Request(bad), SECRET, USER) is None
    now = dc.time.time()
    monkeypatch.setattr(dc.time, "time", lambda: now + dc.DEVICE_COOKIE_TTL_SECONDS + 1)
    assert dc.known_device(_Request(value), SECRET, USER) is None
