"""
Persistent admin audit log and account deletion.

* Every change made through ``/admin/users`` (role, SOC decision, status,
  delete) is recorded — in the same transaction — with who, whom, what and a
  short detail; never an e-mail, password, code or secret.
* ``GET /admin/audit`` pages through it, newest first, for administrators.
* ``DELETE /admin/users/{id}`` uses the same guards as the other changes and
  holds the deleted username for a day.
"""
from __future__ import annotations

import re
import secrets
from typing import Dict, List, Tuple

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService

_JWT_SECRET = secrets.token_hex(32)
_ADMIN_PASS = "AdminStrongPass123"
_PASSWORD = "Correct-Horse-Battery-9"
_AUTH = "/api/v1/auth"
_USERS = "/api/v1/admin/users"
_AUDIT = "/api/v1/admin/audit"


class FakeMailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_ADMIN_PASS)


def _build(tmp_path, admin_hash, *, require_admin_mfa=False):
    settings = WebSettings(
        user_auth_enabled=True,
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username="admin",
        bootstrap_admin_password_hash=admin_hash,
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        require_admin_mfa=require_admin_mfa,
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    app.dependency_overrides[get_enrichment_service] = lambda: FakeService()
    app.state.mailer = FakeMailer()
    return TestClient(app, raise_server_exceptions=False), app


@pytest.fixture()
def env(tmp_path, admin_hash):
    return _build(tmp_path, admin_hash)


def _err(resp) -> str:
    return resp.json()["type"].rsplit("/", 1)[-1]


def _bearer(client, username, password) -> Dict[str, str]:
    resp = client.post(f"{_AUTH}/login", json={"username": username, "password": password})
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _root(client) -> Dict[str, str]:
    return _bearer(client, "admin", _ADMIN_PASS)


def _boss(client, app) -> Dict[str, str]:
    """A stored admin ("manager"), who changes user and analyst accounts."""
    _register(client, app, "boss", role="admin")
    return _bearer(client, "boss", _PASSWORD)


def _register(client, app, username="ayse", role=None) -> int:
    email = f"{username}@example.com"
    client.post(f"{_AUTH}/register",
                json={"username": username, "email": email, "password": _PASSWORD})
    body = [m for m in app.state.mailer.sent if m[0] == email][-1][2]
    code = re.search(r"\b(\d{8})\b", body).group(1)
    client.post(f"{_AUTH}/verify-email", json={"email": email, "code": code})
    store = app.state.account_store
    user_id = store.get_by_username(username).id
    if role:
        store.set_role(user_id, role)
    return user_id


def _audit(client, headers, **params) -> dict:
    resp = client.get(_AUDIT, headers=headers, params=params)
    assert resp.status_code == 200, resp.text
    return resp.json()


# --- what is recorded -------------------------------------------------------------------

def test_role_change_is_recorded(env):
    client, app = env
    user_id = _register(client, app)
    root = _root(client)
    assert client.post(f"{_USERS}/{user_id}/role", headers=_boss(client, app),
                       json={"role": "analyst"}).status_code == 200
    entry = _audit(client, root)["entries"][0]
    boss = app.state.account_store.get_by_username("boss")
    assert entry["actor"] == "boss" and entry["actor_account_id"] == boss.id
    assert (entry["target_id"], entry["action"], entry["detail"]) == (
        user_id, "role", "user->analyst")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", entry["at"])


@pytest.mark.parametrize("decision, detail", [
    ("approve", "approve: user->analyst"), ("reject", "reject"),
])
def test_soc_decisions_are_recorded(env, decision, detail):
    client, app = env
    _register(client, app)
    store = app.state.account_store
    user_id = store.get_by_username("ayse").id
    store._run(lambda c: c.execute(
        "UPDATE users SET requested_role = 'analyst' WHERE id = ?", (user_id,)))
    root = _root(client)
    client.post(f"{_USERS}/{user_id}/role-request", headers=_boss(client, app), json={"decision": decision})
    entry = _audit(client, root)["entries"][0]
    assert (entry["action"], entry["detail"]) == ("role-request", detail)


def test_status_change_is_recorded(env):
    client, app = env
    user_id = _register(client, app)
    root = _root(client)
    client.post(f"{_USERS}/{user_id}/status", headers=_boss(client, app), json={"is_active": False})
    entry = _audit(client, root)["entries"][0]
    assert (entry["action"], entry["detail"]) == ("status", "active->inactive")


def test_a_refused_change_is_not_recorded(env):
    client, app = env
    boss = _register(client, app, "boss", role="admin")
    other = _register(client, app, "other", role="admin")
    headers = _bearer(client, "boss", _PASSWORD)
    resp = client.post(f"{_USERS}/{other}/role", headers=headers, json={"role": "user"})
    assert resp.status_code == 403
    assert _audit(client, _root(client))["total"] == 0
    assert boss


def test_the_log_never_holds_emails_or_passwords(env):
    client, app = env
    user_id = _register(client, app)
    root = _root(client)
    client.post(f"{_USERS}/{user_id}/role", headers=_boss(client, app), json={"role": "analyst"})
    client.delete(f"{_USERS}/{user_id}", headers=root)
    text = str(_audit(client, root))
    assert "@" not in text and _PASSWORD not in text and _ADMIN_PASS not in text


# --- reading the log -------------------------------------------------------------------

def test_log_is_newest_first_and_paged(env):
    client, app = env
    user_id = _register(client, app)
    root, boss = _root(client), _boss(client, app)
    for role in ("analyst", "user", "analyst"):
        client.post(f"{_USERS}/{user_id}/role", headers=boss, json={"role": role})
    page1 = _audit(client, root, limit=2, offset=0)
    page2 = _audit(client, root, limit=2, offset=2)
    assert page1["total"] == page2["total"] == 3
    assert (page1["limit"], page1["offset"]) == (2, 0)
    details = [e["detail"] for e in page1["entries"] + page2["entries"]]
    assert details == ["user->analyst", "analyst->user", "user->analyst"]


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 201}, {"offset": -1}])
def test_paging_is_validated(env, params):
    client, _ = env
    assert client.get(_AUDIT, headers=_root(client), params=params).status_code == 422


def test_log_is_for_administrators_only(env):
    client, app = env
    _register(client, app)
    assert client.get(_AUDIT).status_code == 401
    assert client.get(_AUDIT, headers=_bearer(client, "ayse", _PASSWORD)).status_code == 403


def test_log_follows_the_admin_mfa_policy(tmp_path, admin_hash):
    client, _ = _build(tmp_path, admin_hash, require_admin_mfa=True)
    resp = client.get(_AUDIT, headers=_root(client))
    assert resp.status_code == 403 and _err(resp) == "mfa-required"


# --- deleting accounts -----------------------------------------------------------------

def test_delete_removes_the_account_and_ends_its_sessions(env):
    client, app = env
    user_id = _register(client, app)
    session = _bearer(client, "ayse", _PASSWORD)
    resp = client.delete(f"{_USERS}/{user_id}", headers=_root(client))
    assert resp.status_code == 200 and resp.json() == {"deleted": True, "id": user_id}
    assert app.state.account_store.get_by_id(user_id) is None
    assert client.get(f"{_AUTH}/me", headers=session).status_code == 401
    login = client.post(f"{_AUTH}/login", json={"username": "ayse", "password": _PASSWORD})
    assert login.status_code == 401
    entry = _audit(client, _root(client))["entries"][0]
    assert (entry["action"], entry["target_id"], entry["detail"]) == (
        "delete", user_id, "username=ayse role=user")


def test_deleted_username_cannot_be_registered_again_at_once(env):
    client, app = env
    user_id = _register(client, app)
    client.delete(f"{_USERS}/{user_id}", headers=_root(client))
    resp = client.post(f"{_AUTH}/register", json={
        "username": "ayse", "email": "new@example.com", "password": _PASSWORD})
    assert resp.status_code == 409 and _err(resp) == "username-taken"


def test_admin_cannot_delete_own_account(env):
    client, app = env
    boss = _register(client, app, "boss", role="admin")
    resp = client.delete(f"{_USERS}/{boss}", headers=_bearer(client, "boss", _PASSWORD))
    assert resp.status_code == 403 and _err(resp) == "system-admin-required"
    assert app.state.account_store.get_by_id(boss) is not None


def test_only_the_bootstrap_admin_deletes_accounts(env):
    client, app = env
    _register(client, app, "boss", role="admin")
    other = _register(client, app, "other", role="admin")
    member = _register(client, app, "member")
    boss = _bearer(client, "boss", _PASSWORD)
    for target in (other, member):
        resp = client.delete(f"{_USERS}/{target}", headers=boss)
        assert resp.status_code == 403 and _err(resp) == "system-admin-required"
        assert app.state.account_store.get_by_id(target) is not None
    assert client.delete(f"{_USERS}/{member}", headers=_root(client)).status_code == 200
    assert client.delete(f"{_USERS}/{other}", headers=_root(client)).status_code == 200


def test_delete_unknown_account_is_404(env):
    client, _ = env
    assert client.delete(f"{_USERS}/999", headers=_root(client)).status_code == 404


def test_delete_needs_an_administrator(env):
    client, app = env
    user_id = _register(client, app)
    _register(client, app, "mehmet")
    resp = client.delete(f"{_USERS}/{user_id}", headers=_bearer(client, "mehmet", _PASSWORD))
    assert resp.status_code == 403
    assert app.state.account_store.get_by_id(user_id) is not None
