"""
Self-service SOC role request (``POST /me/role-request``).

Before this, the SOC (``analyst``) role could only be *requested* on the
registration form: an account registered as an everyday user had no way to
ask for it, so administrators never saw such a request.

* A signed-in, stored ``user`` account may request ``analyst``; nothing is
  granted — the request waits for an administrator, exactly like one made at
  registration (same ``requested_role`` field, same admin approve / reject).
* Asking again while a request is pending is a no-op; an ``analyst`` or
  ``admin`` cannot request; ``admin`` is never requestable.
* The bootstrap admin has no stored account; anonymous callers get 401.
* The request is written to the admin audit log and is rate limited.
"""
from __future__ import annotations

import re
import secrets
import sqlite3
from typing import Dict, List, Tuple

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.middleware.rate_limit import _classify
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

_JWT_SECRET = secrets.token_hex(32)
_ADMIN_PASS = "AdminStrongPass123"
_PASSWORD = "Correct-Horse-Battery-9"
_AUTH = "/api/v1/auth"
_REQUEST = "/api/v1/me/role-request"
_ADMIN = "/api/v1/admin/users"


class _Mailer:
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
        user_auth_enabled=True,
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username="admin",
        bootstrap_admin_password_hash=admin_hash,
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        rate_limit_enabled=False,
        require_admin_mfa=False,
    )
    app = create_app(settings)
    app.state.mailer = _Mailer()
    return TestClient(app, raise_server_exceptions=False), app, tmp_path / "accounts.db"


def _type(resp) -> str:
    return resp.json()["type"].rsplit("/", 1)[-1]


def _login(client, username, password) -> Dict[str, str]:
    token = client.post(f"{_AUTH}/login", json={"username": username, "password": password}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _user(client, app, username="ayse", requested_role="user") -> Dict[str, str]:
    email = f"{username}@example.com"
    client.post(f"{_AUTH}/register", json={
        "username": username, "email": email, "password": _PASSWORD, "requested_role": requested_role,
    })
    body = [m for m in app.state.mailer.sent if m[0] == email][-1][2]
    code = re.search(r"\b(\d{8})\b", body).group(1)
    client.post(f"{_AUTH}/verify-email", json={"email": email, "code": code})
    return _login(client, username, _PASSWORD)


def _admin(client) -> Dict[str, str]:
    return _login(client, "admin", _ADMIN_PASS)


def _manager(client, app) -> Dict[str, str]:
    """A stored admin: SOC requests are decided by managers only."""
    _user(client, app, "manager1")
    store = app.state.account_store
    store.set_role(store.get_by_username("manager1").id, "admin")
    return _login(client, "manager1", _PASSWORD)


def _listed(client, username) -> dict:
    users = client.get(_ADMIN, headers=_admin(client)).json()["users"]
    return next(u for u in users if u["username"] == username)


# --- requesting -------------------------------------------------------------------------

def test_user_requests_the_soc_role_and_nothing_is_granted(env):
    client, app, _ = env
    headers = _user(client, app)
    resp = client.post(_REQUEST, json={"role": "analyst"}, headers=headers)
    assert resp.status_code == 200
    assert resp.json() == {"role": "user", "requested_role": "analyst"}
    me = client.get(f"{_AUTH}/me", headers=headers).json()
    assert me["role"] == "user" and me["role_request"] == "analyst"


def test_the_request_appears_for_the_admin_and_can_be_approved(env):
    client, app, _ = env
    headers = _user(client, app)
    client.post(_REQUEST, json={"role": "analyst"}, headers=headers)
    listed = _listed(client, "ayse")
    assert listed["role"] == "user" and listed["requested_role"] == "analyst"

    resp = client.post(f"{_ADMIN}/{listed['id']}/role-request", json={"decision": "approve"}, headers=_manager(client, app))
    assert resp.status_code == 200 and resp.json()["role"] == "analyst"
    assert client.get(f"{_AUTH}/me", headers=_login(client, "ayse", _PASSWORD)).json()["role"] == "analyst"


def test_the_request_can_be_rejected_and_asked_again(env):
    client, app, _ = env
    headers = _user(client, app)
    client.post(_REQUEST, json={"role": "analyst"}, headers=headers)
    user_id = _listed(client, "ayse")["id"]
    client.post(f"{_ADMIN}/{user_id}/role-request", json={"decision": "reject"}, headers=_manager(client, app))
    assert _listed(client, "ayse")["requested_role"] is None

    again = client.post(_REQUEST, json={"role": "analyst"}, headers=headers)
    assert again.status_code == 200 and again.json()["requested_role"] == "analyst"


def test_asking_again_while_pending_changes_nothing(env):
    client, app, db_path = env
    headers = _user(client, app)
    client.post(_REQUEST, json={"role": "analyst"}, headers=headers)
    resp = client.post(_REQUEST, json={"role": "analyst"}, headers=headers)
    assert resp.status_code == 200 and resp.json()["requested_role"] == "analyst"
    with sqlite3.connect(db_path) as db:
        audits = db.execute("select count(*) from admin_audit where action = 'role-request-submitted'").fetchone()[0]
    assert audits == 1


def test_the_request_is_audited(env):
    client, app, db_path = env
    headers = _user(client, app)
    client.post(_REQUEST, json={"role": "analyst"}, headers=headers)
    with sqlite3.connect(db_path) as db:
        row = db.execute(
            "select actor, action, detail from admin_audit where action = 'role-request-submitted'"
        ).fetchone()
    assert row == ("ayse", "role-request-submitted", "user->analyst")


# --- refusals ---------------------------------------------------------------------------

def test_an_analyst_cannot_request(env):
    client, app, _ = env
    headers = _user(client, app, "soc", requested_role="analyst")
    user_id = _listed(client, "soc")["id"]
    client.post(f"{_ADMIN}/{user_id}/role-request", json={"decision": "approve"}, headers=_manager(client, app))
    headers = _login(client, "soc", _PASSWORD)
    resp = client.post(_REQUEST, json={"role": "analyst"}, headers=headers)
    assert resp.status_code == 409 and _type(resp) == "role-request-not-allowed"


@pytest.mark.parametrize("role", ["admin", "user", "superuser", ""])
def test_only_the_soc_role_can_be_requested(env, role):
    client, app, _ = env
    resp = client.post(_REQUEST, json={"role": role}, headers=_user(client, app))
    assert resp.status_code == 422


def test_extra_fields_are_rejected(env):
    client, app, _ = env
    resp = client.post(_REQUEST, json={"role": "analyst", "grant": True}, headers=_user(client, app))
    assert resp.status_code == 422


def test_the_bootstrap_admin_has_no_stored_account(env):
    client, _, _ = env
    resp = client.post(_REQUEST, json={"role": "analyst"}, headers=_admin(client))
    assert resp.status_code == 403 and _type(resp) == "stored-account-required"


def test_anonymous_is_refused(env):
    client, _, _ = env
    assert client.post(_REQUEST, json={"role": "analyst"}).status_code == 401


def test_the_route_is_rate_limited():
    assert _classify("/api/v1/me/role-request", "POST", "/api/v1") is not None
