"""
Refresh-token reuse ends the whole session (token family).

Every token minted at one login — and every token rotated from it — carries
the same family id (``fam``). A refresh token presented a second time means
two parties hold the chain (theft, or a replayed cookie): the server can't
tell which one is legitimate, so it revokes the family. Both the attacker's
and the victim's current refresh *and* access tokens stop working; a fresh
login starts a new, unaffected family. Logout ends its family the same way.
"""
from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security.jwt_tokens import decode_token
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService

_SECRET = secrets.token_hex(32)
_USER = "admin"
_PASS = "AdminStrongPass123"
_REFRESH = "ioc_refresh_token"
_CSRF = "ioc_csrf_token"


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_PASS)


def _build(admin_hash: str) -> TestClient:
    app = create_app(WebSettings(
        user_auth_enabled=True,
        jwt_secret_key=_SECRET,
        bootstrap_admin_username=_USER,
        bootstrap_admin_password_hash=admin_hash,
        rate_limit_enabled=False,
    ))
    app.dependency_overrides[get_enrichment_service] = lambda: FakeService()
    return TestClient(app, raise_server_exceptions=False)


def _login(client: TestClient) -> str:
    r = client.post("/api/v1/auth/login", json={"username": _USER, "password": _PASS})
    assert r.status_code == 200
    return r.json()["access_token"]


def _refresh(client: TestClient, refresh: str, csrf: str):
    # Present exactly these cookies (the jar may hold path-scoped copies).
    client.cookies.clear()
    client.cookies.set(_REFRESH, refresh)
    client.cookies.set(_CSRF, csrf)
    return client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})


def _new_refresh(resp) -> str:
    return resp.cookies.get(_REFRESH)


def _new_csrf(resp) -> str:
    return resp.cookies.get(_CSRF)


def _me(client: TestClient, access: str) -> int:
    return client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access}"}).status_code


def _family(token: str, audience_type: str) -> str | None:
    return decode_token(token, secret=_SECRET, expected_type=audience_type).family


def test_tokens_of_one_login_share_a_family(admin_hash: str) -> None:
    client = _build(admin_hash)
    access = _login(client)
    refresh = client.cookies.get(_REFRESH)
    fam = _family(refresh, "refresh")
    assert fam and _family(access, "access") == fam

    rotated = _refresh(client, refresh, client.cookies.get(_CSRF))
    assert rotated.status_code == 200
    assert _family(_new_refresh(rotated), "refresh") == fam
    assert _family(rotated.json()["access_token"], "access") == fam


def test_two_logins_get_different_families(admin_hash: str) -> None:
    a, b = _build(admin_hash), _build(admin_hash)
    _login(a)
    _login(b)
    assert _family(a.cookies.get(_REFRESH), "refresh") != _family(b.cookies.get(_REFRESH), "refresh")


def test_reuse_revokes_the_whole_family(admin_hash: str) -> None:
    victim = _build(admin_hash)
    _login(victim)
    stolen = victim.cookies.get(_REFRESH)
    csrf = victim.cookies.get(_CSRF)

    # Attacker rotates first with the stolen cookie and gets a working session.
    attacker = TestClient(victim.app, raise_server_exceptions=False)
    first = _refresh(attacker, stolen, csrf)
    assert first.status_code == 200
    attacker_access = first.json()["access_token"]
    attacker_refresh, attacker_csrf = _new_refresh(first), _new_csrf(first)
    assert _me(attacker, attacker_access) == 200

    # The victim presents the same (already used) token: reuse detected.
    assert _refresh(victim, stolen, csrf).status_code == 401

    # The attacker's chain is dead too: refresh and access token.
    assert _refresh(attacker, attacker_refresh, attacker_csrf).status_code == 401
    assert _me(attacker, attacker_access) == 401


def test_new_login_after_reuse_works(admin_hash: str) -> None:
    client = _build(admin_hash)
    _login(client)
    refresh, csrf = client.cookies.get(_REFRESH), client.cookies.get(_CSRF)
    assert _refresh(client, refresh, csrf).status_code == 200
    assert _refresh(client, refresh, csrf).status_code == 401  # family revoked

    client.cookies.clear()
    r = client.post("/api/v1/auth/login", json={"username": _USER, "password": _PASS})
    assert r.status_code == 200
    assert _me(client, r.json()["access_token"]) == 200
    assert _refresh(client, _new_refresh(r), _new_csrf(r)).status_code == 200


def test_logout_ends_the_family(admin_hash: str) -> None:
    client = _build(admin_hash)
    first_access = _login(client)
    csrf = client.cookies.get(_CSRF)
    rotated = _refresh(client, client.cookies.get(_REFRESH), csrf)
    assert rotated.status_code == 200
    current_access = rotated.json()["access_token"]
    assert _me(client, first_access) == 200  # older access token of the same session

    client.cookies.clear()
    client.cookies.set(_REFRESH, _new_refresh(rotated))
    client.cookies.set(_CSRF, _new_csrf(rotated))
    r = client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": _new_csrf(rotated), "Authorization": f"Bearer {current_access}"},
    )
    assert r.status_code == 200
    assert _me(client, first_access) == 401
    assert _me(client, current_access) == 401
