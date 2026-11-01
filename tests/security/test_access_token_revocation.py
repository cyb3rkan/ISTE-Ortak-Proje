"""
Logout ends the access token too, not only the refresh token.

Before the fix ``POST /auth/logout`` revoked the refresh token but the access
token it had been used with stayed valid until it expired (15 minutes by
default): a token copied before logout kept working after it. Logout now
revokes the access token presented in the ``Authorization`` header, and every
access-token check consults the same denylist (fail closed).
"""
from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.api.security.token_store import RedisTokenDenylist
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService
from .test_redis_backends import BrokenRedis, FakeRedis

_SECRET = secrets.token_hex(32)
_USER = "admin"
_PASS = "AdminStrongPass123"
_CSRF = "ioc_csrf_token"
_ME = "/api/v1/auth/me"


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_PASS)


def _build(admin_hash: str) -> TestClient:
    settings = WebSettings(
        user_auth_enabled=True,
        jwt_secret_key=_SECRET,
        bootstrap_admin_username=_USER,
        bootstrap_admin_password_hash=admin_hash,
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    app.dependency_overrides[get_enrichment_service] = lambda: FakeService()
    return TestClient(app, raise_server_exceptions=False)


def _login(client: TestClient) -> dict:
    r = client.post("/api/v1/auth/login", json={"username": _USER, "password": _PASS})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _logout(client: TestClient, headers: dict | None = None):
    csrf = client.cookies.get(_CSRF)
    return client.post(
        "/api/v1/auth/logout", headers={"X-CSRF-Token": csrf, **(headers or {})}
    )


def test_access_token_stops_working_after_logout(admin_hash: str) -> None:
    client = _build(admin_hash)
    bearer = _login(client)
    assert client.get(_ME, headers=bearer).status_code == 200
    assert _logout(client, bearer).status_code == 200
    assert client.get(_ME, headers=bearer).status_code == 401


def test_revoked_access_token_is_refused_on_protected_api_routes(admin_hash: str) -> None:
    client = _build(admin_hash)
    bearer = _login(client)
    assert client.get("/api/v1/cache", headers=bearer).status_code == 200
    _logout(client, bearer)
    assert client.get("/api/v1/cache", headers=bearer).status_code == 401


def test_logout_only_revokes_the_presented_session(admin_hash: str) -> None:
    other_device = _build(admin_hash)
    other_bearer = _login(other_device)
    client = TestClient(other_device.app, raise_server_exceptions=False)
    bearer = _login(client)
    _logout(client, bearer)
    assert client.get(_ME, headers=bearer).status_code == 401
    assert other_device.get(_ME, headers=other_bearer).status_code == 200


def test_logout_without_access_token_still_succeeds(admin_hash: str) -> None:
    client = _build(admin_hash)
    _login(client)
    assert _logout(client).status_code == 200


def test_logout_requires_csrf_before_revoking(admin_hash: str) -> None:
    """A cross-site request cannot end someone's access token."""
    client = _build(admin_hash)
    bearer = _login(client)
    r = client.post("/api/v1/auth/logout", headers={**bearer, "X-CSRF-Token": "wrong"})
    assert r.status_code == 403
    assert client.get(_ME, headers=bearer).status_code == 200


def test_access_token_revocation_is_shared_through_redis(admin_hash: str) -> None:
    shared = RedisTokenDenylist(FakeRedis())
    client = _build(admin_hash)
    client.app.state.token_denylist = shared
    bearer = _login(client)
    _logout(client, bearer)
    other_worker = _build(admin_hash)
    other_worker.app.state.token_denylist = shared
    assert other_worker.get(_ME, headers=bearer).status_code == 401


def test_access_check_fails_closed_when_store_down(admin_hash: str) -> None:
    client = _build(admin_hash)
    bearer = _login(client)
    client.app.state.token_denylist = RedisTokenDenylist(BrokenRedis())
    assert client.get(_ME, headers=bearer).status_code == 401
