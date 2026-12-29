"""
SOC role requests and the admin user-management API.

A registration may *request* the SOC (``analyst``) role; the account still
starts as ``user`` and only an administrator's approval changes that. Only
admins reach ``/admin/users``; nobody changes their own account. Stored admins
manage user and analyst accounts; admin accounts (and granting the admin role)
are reserved for the bootstrap admin.
"""
from __future__ import annotations

import re
import secrets
from typing import List, Tuple

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService

_JWT_SECRET = secrets.token_hex(32)
_ADMIN_USER = "admin"
_ADMIN_PASS = "AdminStrongPass123"
_PASSWORD = "Correct-Horse-Battery-9"
_AUTH = "/api/v1/auth"
_ADMIN = "/api/v1/admin/users"


class FakeMailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_ADMIN_PASS)


@pytest.fixture()
def env(tmp_path, admin_hash):
    settings = WebSettings(
        # Admin MFA has its own tests (test_admin_mfa_api); off here.
        require_admin_mfa=False,
        user_auth_enabled=True,
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username=_ADMIN_USER,
        bootstrap_admin_password_hash=admin_hash,
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    fake = FakeService()
    app.dependency_overrides[get_enrichment_service] = lambda: fake
    app.state.mailer = FakeMailer()
    return TestClient(app, raise_server_exceptions=False), app


def _err(resp) -> str:
    return resp.json()["type"].rsplit("/", 1)[-1]


def _verified(client, app, username, *, requested_role=None) -> int:
    email = f"{username}@example.com"
    body = {"username": username, "email": email, "password": _PASSWORD}
    if requested_role is not None:
        body["requested_role"] = requested_role
    resp = client.post(f"{_AUTH}/register", json=body)
    assert resp.status_code == 202, resp.text
    mail = [m for m in app.state.mailer.sent if m[0] == email][-1]
    code = re.search(r"\b(\d{8})\b", mail[2]).group(1)
    assert client.post(f"{_AUTH}/verify-email", json={"email": email, "code": code}).status_code == 200
    return app.state.account_store.get_by_username(username).id


def _token(client, username, password=_PASSWORD) -> dict:
    resp = client.post(f"{_AUTH}/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _bootstrap(client) -> dict:
    return _token(client, _ADMIN_USER, _ADMIN_PASS)


def _manager(client, app, username="manager1") -> dict:
    """A stored admin: user and analyst accounts are theirs to manage."""
    app.state.account_store.set_role(_verified(client, app, username), "admin")
    return _token(client, username)


# --- registration: a request, never a grant -------------------------------------

def test_soc_request_starts_as_user_with_pending_request(env):
    client, app = env
    _verified(client, app, "soc1", requested_role="analyst")
    resp = client.post(f"{_AUTH}/login", json={"username": "soc1", "password": _PASSWORD})
    user = resp.json()["user"]
    assert user["role"] == "user"
    assert user["role_request"] == "analyst"


def test_plain_registration_has_no_role_request(env):
    client, app = env
    _verified(client, app, "plain1", requested_role="user")
    me = client.get(f"{_AUTH}/me", headers=_token(client, "plain1")).json()
    assert me["role"] == "user"
    assert "role_request" not in me


@pytest.mark.parametrize("requested", ["admin", "root", ""])
def test_admin_role_cannot_be_requested(env, requested):
    client, _ = env
    resp = client.post(f"{_AUTH}/register", json={
        "username": "evil1", "email": "evil1@example.com", "password": _PASSWORD,
        "requested_role": requested,
    })
    assert resp.status_code == 422


# --- access control -----------------------------------------------------------------

def test_admin_users_requires_auth(env):
    client, _ = env
    assert client.get(_ADMIN).status_code == 401


@pytest.mark.parametrize("role", ["user", "analyst"])
def test_non_admin_is_forbidden(env, role):
    client, app = env
    uid = _verified(client, app, "member1")
    app.state.account_store.set_role(uid, role)
    headers = _token(client, "member1")
    assert client.get(_ADMIN, headers=headers).status_code == 403
    resp = client.post(f"{_ADMIN}/{uid}/role", json={"role": "admin"}, headers=headers)
    assert resp.status_code == 403
    assert app.state.account_store.get_by_id(uid).role == role


def test_admin_routes_404_when_user_auth_disabled(tmp_path):
    client = TestClient(create_app(WebSettings(
        auth_enabled=True, api_keys=["k-" + secrets.token_urlsafe(32)],
        accounts_db_path=str(tmp_path / "a.db"), rate_limit_enabled=False,
    )), raise_server_exceptions=False)
    assert client.get(_ADMIN).status_code == 404


# --- listing ------------------------------------------------------------------------

def test_list_users(env):
    client, app = env
    _verified(client, app, "soc1", requested_role="analyst")
    _verified(client, app, "plain1")
    resp = client.get(_ADMIN, headers=_bootstrap(client))
    assert resp.status_code == 200
    users = {u["username"]: u for u in resp.json()["users"]}
    assert set(users) == {"soc1", "plain1"}
    soc = users["soc1"]
    assert soc["role"] == "user" and soc["requested_role"] == "analyst"
    assert soc["email"] == "soc1@example.com"
    assert soc["email_verified"] is True and soc["is_active"] is True
    assert isinstance(soc["id"], int) and soc["created_at"].endswith("Z")
    assert "password_hash" not in resp.text and "$argon2" not in resp.text


# --- role requests -------------------------------------------------------------------

def test_approve_soc_request(env):
    client, app = env
    uid = _verified(client, app, "soc1", requested_role="analyst")
    old = _token(client, "soc1")
    resp = client.post(f"{_ADMIN}/{uid}/role-request", json={"decision": "approve"},
                       headers=_manager(client, app))
    assert resp.status_code == 200
    assert resp.json()["role"] == "analyst" and resp.json()["requested_role"] is None
    # The change applies to the existing session at once.
    me = client.get(f"{_AUTH}/me", headers=old).json()
    assert me["role"] == "analyst" and "role_request" not in me


def test_reject_soc_request(env):
    client, app = env
    uid = _verified(client, app, "soc1", requested_role="analyst")
    resp = client.post(f"{_ADMIN}/{uid}/role-request", json={"decision": "reject"},
                       headers=_manager(client, app))
    assert resp.status_code == 200
    assert resp.json()["role"] == "user" and resp.json()["requested_role"] is None


def test_decision_without_pending_request_is_409(env):
    client, app = env
    uid = _verified(client, app, "plain1")
    resp = client.post(f"{_ADMIN}/{uid}/role-request", json={"decision": "approve"},
                       headers=_manager(client, app))
    assert resp.status_code == 409
    assert _err(resp) == "no-pending-request"
    assert app.state.account_store.get_by_id(uid).role == "user"


# --- role changes ----------------------------------------------------------------------

def test_bootstrap_admin_can_grant_and_revoke_admin(env):
    client, app = env
    uid = _verified(client, app, "boss1")
    headers = _bootstrap(client)
    assert client.post(f"{_ADMIN}/{uid}/role", json={"role": "admin"}, headers=headers).json()["role"] == "admin"
    # The new admin can use admin routes.
    assert client.get(_ADMIN, headers=_token(client, "boss1")).status_code == 200
    assert client.post(f"{_ADMIN}/{uid}/role", json={"role": "user"}, headers=headers).json()["role"] == "user"


def test_stored_admin_manages_members_but_not_admins(env):
    client, app = env
    admin_id = _verified(client, app, "boss1")
    other_admin = _verified(client, app, "boss2")
    member = _verified(client, app, "member1")
    store = app.state.account_store
    store.set_role(admin_id, "admin")
    store.set_role(other_admin, "admin")
    headers = _token(client, "boss1")

    ok = client.post(f"{_ADMIN}/{member}/role", json={"role": "analyst"}, headers=headers)
    assert ok.status_code == 200 and ok.json()["role"] == "analyst"

    grant = client.post(f"{_ADMIN}/{member}/role", json={"role": "admin"}, headers=headers)
    assert grant.status_code == 403 and _err(grant) == "admin-protected"

    touch = client.post(f"{_ADMIN}/{other_admin}/status", json={"is_active": False}, headers=headers)
    assert touch.status_code == 403 and _err(touch) == "admin-protected"
    assert store.get_by_id(other_admin).is_active is True


def test_admin_cannot_change_own_account(env):
    client, app = env
    uid = _verified(client, app, "boss1")
    app.state.account_store.set_role(uid, "admin")
    headers = _token(client, "boss1")
    resp = client.post(f"{_ADMIN}/{uid}/role", json={"role": "user"}, headers=headers)
    # Self-protection is checked before admin protection.
    assert resp.status_code == 403 and _err(resp) == "self-action-forbidden"
    resp = client.post(f"{_ADMIN}/{uid}/status", json={"is_active": False}, headers=headers)
    assert resp.status_code == 403 and _err(resp) == "self-action-forbidden"


@pytest.mark.parametrize("role", ["root", "", "ADMIN"])
def test_invalid_role_is_422(env, role):
    client, app = env
    uid = _verified(client, app, "member1")
    resp = client.post(f"{_ADMIN}/{uid}/role", json={"role": role}, headers=_bootstrap(client))
    assert resp.status_code == 422


def test_unknown_user_is_404(env):
    client, _ = env
    headers = _bootstrap(client)
    assert client.post(f"{_ADMIN}/9999/role", json={"role": "user"}, headers=headers).status_code == 404
    assert client.post(f"{_ADMIN}/0/role", json={"role": "user"}, headers=headers).status_code == 422


# --- account status -------------------------------------------------------------------

def test_deactivate_ends_sessions_and_blocks_login(env):
    client, app = env
    uid = _verified(client, app, "member1")
    session = _token(client, "member1")
    headers = _manager(client, app)
    resp = client.post(f"{_ADMIN}/{uid}/status", json={"is_active": False}, headers=headers)
    assert resp.status_code == 200 and resp.json()["is_active"] is False
    assert client.get(f"{_AUTH}/me", headers=session).status_code == 401
    login = client.post(f"{_AUTH}/login", json={"username": "member1", "password": _PASSWORD})
    assert login.status_code == 401
    client.post(f"{_ADMIN}/{uid}/status", json={"is_active": True}, headers=headers)
    assert client.post(f"{_AUTH}/login", json={"username": "member1", "password": _PASSWORD}).status_code == 200


def test_admin_changes_are_audited_without_secrets(env, caplog):
    import logging

    client, app = env
    caplog.set_level(logging.INFO, logger="ioc_enricher.web.auth")
    uid = _verified(client, app, "member1")
    client.post(f"{_ADMIN}/{uid}/role", json={"role": "analyst"}, headers=_manager(client, app))
    lines = [r.getMessage() for r in caplog.records if "account-admin-change" in r.getMessage()]
    assert lines and "role=analyst" in lines[-1] and f"target_id={uid}" in lines[-1]
    assert "member1@example.com" not in caplog.text and _PASSWORD not in caplog.text


def test_guard_is_enforced_by_the_write_not_only_the_earlier_read(env, monkeypatch):
    """Race: the target becomes admin between the check and the write."""
    client, app = env
    admin_id = _verified(client, app, "boss1")
    member = _verified(client, app, "member1")
    store = app.state.account_store
    store.set_role(admin_id, "admin")
    headers = _token(client, "boss1")

    real_get = store.get_by_id
    calls = {"n": 0}

    def stale_then_promote(user_id):
        calls["n"] += 1
        record = real_get(user_id)
        if calls["n"] == 1 and user_id == member:
            store.set_role(member, "admin")      # concurrent promotion
        return record                             # the router sees the stale "user"

    monkeypatch.setattr(store, "get_by_id", stale_then_promote)
    resp = client.post(f"{_ADMIN}/{member}/status", json={"is_active": False}, headers=headers)
    assert resp.status_code == 403 and _err(resp) == "admin-protected"
    assert real_get(member).is_active is True
