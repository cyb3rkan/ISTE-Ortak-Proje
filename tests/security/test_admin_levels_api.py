"""
Two administrator levels: "system" (the env bootstrap admin) and "manager"
(stored accounts with the admin role), and the endpoints each may use.

Every endpoint is tried by nobody, a user, an analyst, a manager and the
system admin, with only cookies, and with sessions that did not pass MFA. The
guards are also tried against a change made between the check and the write.
"""
from __future__ import annotations

import csv
import io
import logging
import re
import secrets
import sqlite3
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security import account_store as store_module
from ioc_enricher.web.api.security import totp
from ioc_enricher.web.api.security.account_store import AccountStore, AuditEntry
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService

_JWT = secrets.token_hex(32)
_ADMIN_PASS = "AdminStrongPass123"
_PASSWORD = "Correct-Horse-Battery-9"
_API = "/api/v1"
_ORIGIN = "http://localhost:5173"
_TOTP = totp.generate_secret()
_API_KEY = "k-" + secrets.token_urlsafe(32)
_ADMIN_KEY = "a-" + secrets.token_urlsafe(32)


class FakeMailer:
    def __init__(self, configured=True):
        self.configured = configured
        self.sent = []

    def send(self, to, subject, body):
        self.sent.append((to, subject, body))


@pytest.fixture(scope="module")
def hashes():
    return hash_password(_ADMIN_PASS), hash_password(_PASSWORD)


@pytest.fixture()
def build(tmp_path, hashes):
    def make(**overrides):
        options = dict(
            require_admin_mfa=False, user_auth_enabled=True, jwt_secret_key=_JWT,
            bootstrap_admin_username="root", bootstrap_admin_password_hash=hashes[0],
            registration_enabled=True, accounts_db_path=str(tmp_path / "accounts.db"),
            rate_limit_enabled=False, cors_allowed_origins=[_ORIGIN],
        )
        options.update(overrides)
        app = create_app(WebSettings(**options))
        service, mailer = FakeService(), FakeMailer()
        app.dependency_overrides[get_enrichment_service] = lambda: service
        app.state.mailer = mailer
        client = TestClient(app, raise_server_exceptions=False)
        store = app.state.account_store
        env = SimpleNamespace(client=client, app=app, store=store, service=service,
                              mailer=mailer, path=tmp_path / "accounts.db", hash=hashes[1])
        env.ids = {
            "member": _account(env, "member"),
            "soc": _account(env, "soc", role="analyst"),
            "boss": _account(env, "boss", role="admin"),
            "boss2": _account(env, "boss2", role="admin"),
            "target": _account(env, "target"),
        }
        return env
    return make


@pytest.fixture()
def env(build):
    return build()


def _sql(env, statement, *params):
    conn = sqlite3.connect(env.path)
    try:
        rows = conn.execute(statement, params).fetchall()
        conn.commit()
        return rows
    finally:
        conn.close()


def _account(env, name, *, role="user", verified=True):
    record = env.store.create_user(
        username=name, email=f"{name}@example.com", password_hash=env.hash, role=role)
    if verified:
        _sql(env, "UPDATE users SET email_verified_at = 1 WHERE id = ?", record.id)
    return record.id


def _login(env, name):
    password = _ADMIN_PASS if name == "root" else _PASSWORD
    resp = env.client.post(f"{_API}/auth/login", json={"username": name, "password": password})
    env.client.cookies.clear()
    return resp


def _as(env, name):
    if name is None:
        return {}
    resp = _login(env, name)
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _err(resp):
    return resp.json()["type"].rsplit("/", 1)[-1]


def _enable_mfa(env, user_id):
    assert env.store.mfa_begin(user_id, b"n" * 12, b"c")
    assert env.store.mfa_activate(user_id, 1, ["r1", "r2"])


def _actions(env):
    return [r.action for r in env.store.list_audit()[0]]


#: name -> (method, path, JSON body, who may use it, success status)
_MANAGERS, _SYSTEM, _SIGNED_IN = {"boss"}, {"root"}, {"member", "soc", "boss", "root"}
ENDPOINTS = {
    "delete": ("DELETE", "/admin/users/{id}", None, _SYSTEM, 200),
    "cache": ("DELETE", "/cache?confirm=true", None, _SYSTEM, 200),
    "system": ("GET", "/admin/system", None, _SYSTEM, 200),
    "registration": ("PUT", "/admin/settings/registration", {"enabled": False}, _SYSTEM, 200),
    "export": ("GET", "/admin/audit/export", None, _SYSTEM, 200),
    "sessions": ("POST", "/admin/users/{id}/sessions/revoke", None, _MANAGERS, 200),
    "password": ("POST", "/admin/users/{id}/password-reset", None, _MANAGERS, 202),
    "mfa": ("POST", "/admin/users/{id}/mfa/reset", None, _MANAGERS, 200),
    "announce": ("PUT", "/admin/announcement", {"message": "Bakım", "level": "info"}, _MANAGERS, 200),
    "unannounce": ("DELETE", "/admin/announcement", None, _MANAGERS, 200),
    "status": ("POST", "/admin/users/{id}/status", {"is_active": False, "reason": "x"}, _MANAGERS, 200),
    "read-announcement": ("GET", "/announcement", None, _SIGNED_IN, 200),
    "history": ("GET", "/announcements", None, _SIGNED_IN, 200),
    "mark-read": ("POST", "/announcements/read", {"up_to_id": 1}, _SIGNED_IN, 200),
    # 404: past the permission check, there is no such announcement.
    "delete-announcement": ("DELETE", "/admin/announcements/1", None, _MANAGERS, 404),
}
_ADMIN_ENDPOINTS = [
    n for n in ENDPOINTS if n not in ("read-announcement", "history", "mark-read")]
_TARGET_ENDPOINTS = [n for n, e in ENDPOINTS.items() if "{id}" in e[1]]


def _call(env, name, headers, user_id=None, **kwargs):
    method, path, body, _, _ = ENDPOINTS[name]
    path = path.replace("{id}", str(env.ids["target"] if user_id is None else user_id))
    return env.client.request(method, _API + path, json=body, headers=headers, **kwargs)


def _snapshot(env):
    tables = ("users", "mfa_credentials", "mfa_recovery_codes", "account_codes",
              "app_settings", "announcements", "admin_audit")
    # last_login_at changes with every sign-in of the test itself.
    return {t: [tuple(v for v in row) for row in _sql(
        env, f"SELECT * FROM {t} ORDER BY 1" if t != "users" else
        "SELECT id, username, role, is_active, sessions_valid_after, updated_at FROM users ORDER BY 1"
    )] for t in tables}


# --- who may do what -------------------------------------------------------------------

@pytest.mark.parametrize("name", list(ENDPOINTS))
def test_access_matrix(env, name):
    _, _, _, allowed, success = ENDPOINTS[name]
    _enable_mfa(env, env.ids["target"])
    headers = {who: _as(env, who) for who in (None, "member", "soc", "boss", "root")}
    before = _snapshot(env)
    for who in (None, "member", "soc", "boss", "root"):
        if who in allowed:
            continue
        resp = _call(env, name, headers[who])
        assert resp.status_code == (401 if who is None else 403), (who, resp.text)
        if who == "boss":
            assert _err(resp) == "system-admin-required"
        if who == "root":
            assert _err(resp) == "manager-admin-required"
    assert _snapshot(env) == before and env.service.clear_cache_calls == 0
    assert env.mailer.sent == []
    for who in sorted(allowed):
        resp = _call(env, name, headers[who])
        assert resp.status_code == success, (who, resp.text)


@pytest.mark.parametrize("name", ["mfa", "password"])
def test_system_admin_may_also(env, name):
    """The same operation, but on an administrator's account only."""
    _enable_mfa(env, env.ids["target"])
    _enable_mfa(env, env.ids["boss2"])
    root = _as(env, "root")
    refused = _call(env, name, root)
    assert refused.status_code == 403 and _err(refused) == "manager-admin-required"
    assert _call(env, name, root, env.ids["boss2"]).status_code == ENDPOINTS[name][4]


@pytest.mark.parametrize("name", list(ENDPOINTS))
def test_cookies_alone_are_refused(env, name):
    """Only ``Authorization: Bearer`` counts. The browser never sends that by
    itself, so a cross-site request (cookies only) can do nothing — also with
    the CSRF cookie echoed back."""
    resp = env.client.post(
        f"{_API}/auth/login", json={"username": "root", "password": _ADMIN_PASS})
    cookies = dict(resp.cookies)
    assert {"ioc_refresh_token", "ioc_csrf_token"} <= set(cookies)
    env.client.cookies.clear()
    raw = "; ".join(f"{k}={v}" for k, v in cookies.items())
    raw += f"; access_token={resp.json()['access_token']}"
    before = _snapshot(env)
    for extra in ({}, {"X-CSRF-Token": cookies["ioc_csrf_token"]}):
        got = _call(env, name, {"Cookie": raw, "Origin": "https://evil.example", **extra})
        assert got.status_code == 401
    assert _snapshot(env) == before and env.service.clear_cache_calls == 0


@pytest.mark.parametrize("path", ["/admin/users", "/admin/audit"])
def test_cookies_alone_are_refused_by_the_older_admin_routes(env, path):
    resp = env.client.post(
        f"{_API}/auth/login", json={"username": "root", "password": _ADMIN_PASS})
    assert resp.status_code == 200 and env.client.cookies
    assert env.client.get(f"{_API}{path}").status_code == 401


@pytest.mark.parametrize("who", ["boss", "root"])
def test_sessions_without_mfa_are_refused(build, who):
    env = build(require_admin_mfa=True)
    headers = _as(env, who)
    for name in _ADMIN_ENDPOINTS:
        resp = _call(env, name, headers)
        assert resp.status_code == 403 and _err(resp) == "mfa-required", name
    # Reading the announcement is not an administrator operation.
    assert _call(env, "read-announcement", headers).status_code == 200


def test_mfa_session_passes_and_carries_the_level(build):
    env = build(require_admin_mfa=True, bootstrap_admin_totp_secret=_TOTP)
    challenge = _login(env, "root").json()
    resp = env.client.post(f"{_API}/auth/login/mfa", json={
        "mfa_token": challenge["mfa_token"], "code": totp.code_at(_TOTP, time.time())})
    assert resp.status_code == 200 and resp.json()["user"]["admin_level"] == "system"
    headers = {"Authorization": f"Bearer {resp.json()['access_token']}"}
    assert _call(env, "system", headers).json()["admin_mfa_required"] is True


@pytest.mark.parametrize("name", list(ENDPOINTS))
def test_routes_do_not_exist_without_user_auth(build, name):
    env = build(user_auth_enabled=False, auth_enabled=True, api_keys=[_API_KEY],
                admin_api_keys=[_ADMIN_KEY])
    resp = _call(env, name, {"X-API-Key": _API_KEY})
    assert resp.status_code == (401 if name == "cache" else 404)


@pytest.mark.parametrize("name", _TARGET_ENDPOINTS)
def test_own_account_is_refused(env, name):
    boss = env.ids["boss"]
    _enable_mfa(env, env.ids["boss2"])
    headers = _as(env, "boss")
    resp = _call(env, name, headers, boss)
    assert resp.status_code == 403
    assert _err(resp) == ("system-admin-required" if name == "delete" else "self-action-forbidden")
    assert env.client.get(f"{_API}/auth/me", headers=headers).status_code == 200
    assert _actions(env) == []


@pytest.mark.parametrize("name", _TARGET_ENDPOINTS)
def test_manager_cannot_touch_an_admin_but_system_can(env, name):
    other = env.ids["boss2"]
    manager = _as(env, "boss")
    _enable_mfa(env, other)
    resp = _call(env, name, manager, other)
    assert resp.status_code == 403
    assert _err(resp) == ("system-admin-required" if name == "delete" else "admin-protected")
    assert _actions(env) == [] and env.mailer.sent == []
    assert _call(env, name, _as(env, "root"), other).status_code == ENDPOINTS[name][4]


@pytest.mark.parametrize("name", _TARGET_ENDPOINTS)
def test_unknown_account_is_404(env, name):
    assert _call(env, name, _as(env, "root"), 9999).status_code == 404


# --- the level in UserInfo ---------------------------------------------------------------

@pytest.mark.parametrize("who, level", [
    ("root", "system"), ("boss", "manager"), ("soc", None), ("member", None)])
def test_admin_level_in_login_refresh_and_me(env, who, level):
    password = _ADMIN_PASS if who == "root" else _PASSWORD
    login = env.client.post(f"{_API}/auth/login", json={"username": who, "password": password})
    refresh = env.client.post(f"{_API}/auth/refresh", headers={
        "X-CSRF-Token": env.client.cookies["ioc_csrf_token"]})
    me = env.client.get(f"{_API}/auth/me", headers={
        "Authorization": f"Bearer {refresh.json()['access_token']}"})
    for user in (login.json()["user"], refresh.json()["user"], me.json()):
        assert user["role"] in ("user", "analyst", "admin")
        if level is None:
            assert "admin_level" not in user
        else:
            assert user["admin_level"] == level


def test_bootstrap_account_with_another_role_is_not_system(build):
    env = build(bootstrap_admin_role="analyst")
    resp = _login(env, "root")
    assert "admin_level" not in resp.json()["user"]
    headers = {"Authorization": f"Bearer {resp.json()['access_token']}"}
    assert _call(env, "system", headers).status_code == 403


# --- changes between the check and the write ------------------------------------------------

_RACES = [n for n in _TARGET_ENDPOINTS if n != "delete"]


def _change_after_first_read(env, monkeypatch, user_id, change):
    """*change* runs right after the route has read the target."""
    real, done = env.store.get_by_id, []

    def stale(wanted):
        record = real(wanted)
        if wanted == user_id and not done:
            done.append(True)
            change()
        return record
    monkeypatch.setattr(env.store, "get_by_id", stale)


@pytest.mark.parametrize("name", _RACES)
def test_target_promoted_during_the_request(env, monkeypatch, name):
    target = env.ids["target"]
    _enable_mfa(env, target)
    headers = _as(env, "boss")
    _change_after_first_read(env, monkeypatch, target, lambda: env.store.set_role(target, "admin"))
    resp = _call(env, name, headers)
    assert resp.status_code == 403 and _err(resp) == "admin-protected"
    assert _actions(env) == [] and env.mailer.sent == []
    assert env.store.get_mfa(target) is not None
    assert _sql(env, "SELECT is_active, sessions_valid_after FROM users WHERE id = ?", target) == [(1, None)]


@pytest.mark.parametrize("change", ["demote", "disable", "delete"])
@pytest.mark.parametrize("name", _RACES)
def test_manager_losing_the_role_during_the_request(env, monkeypatch, name, change):
    target, boss = env.ids["target"], env.ids["boss"]
    _enable_mfa(env, target)
    headers = _as(env, "boss")
    _change_after_first_read(env, monkeypatch, target, {
        "demote": lambda: env.store.set_role(boss, "user"),
        "disable": lambda: env.store.set_active(boss, False),
        "delete": lambda: env.store.delete_user(boss),
    }[change])
    resp = _call(env, name, headers)
    assert resp.status_code == 403 and _err(resp) == "authentication-forbidden"
    assert _actions(env) == [] and env.mailer.sent == []


def test_writes_by_a_former_admin_match_no_row(env):
    """The store refuses on its own, whatever the route checked."""
    boss, target = env.ids["boss"], env.ids["target"]
    _enable_mfa(env, target)
    env.store.set_announcement("eski", "info", None, actor_id=boss, audit=AuditEntry("boss", boss, "announcement-set"))
    env.store.set_role(boss, "user")
    entry = AuditEntry("boss", boss, "status")
    before = _snapshot(env)
    guards = dict(target_roles=("user", "analyst"), not_username="boss", actor_id=boss, audit=entry)
    assert env.store.admin_revoke_sessions(target, **guards) is None
    assert env.store.admin_reset_mfa(target, **guards) is None
    assert env.store.admin_issue_reset_code(target, "h", ttl_seconds=60, cooldown_seconds=0, **guards) is None
    assert env.store.set_active(target, False, **guards) is None
    assert env.store.delete_user(target, **guards) is None
    assert env.store.set_announcement("yeni", "info", None, actor_id=boss, audit=entry) is None
    assert env.store.clear_announcement(actor_id=boss, audit=entry) is False
    assert _snapshot(env) == before


def _together(count, call):
    barrier, results = threading.Barrier(count), []

    def run():
        barrier.wait()
        try:
            results.append(call())
        except Exception as exc:  # noqa: BLE001
            results.append(exc)
    threads = [threading.Thread(target=run) for _ in range(count)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return results


def test_concurrent_resets_act_once(env):
    target = env.ids["target"]
    _enable_mfa(env, target)
    entry = AuditEntry("root", None, "mfa-reset")
    done = _together(5, lambda: env.store.admin_reset_mfa(target, audit=entry))
    assert sum(r is not None for r in done) == 1
    entry = AuditEntry("root", None, "password-reset-email")
    codes = _together(5, lambda: env.store.admin_issue_reset_code(
        target, "h", ttl_seconds=60, cooldown_seconds=60, audit=entry))
    assert sum(isinstance(r, store_module.CodeThrottled) for r in codes) == 4
    assert sorted(_actions(env)) == ["mfa-reset", "password-reset-email"]


def test_failed_audit_write_undoes_the_change(env, monkeypatch):
    target = env.ids["target"]
    _enable_mfa(env, target)
    headers = {who: _as(env, who) for who in ("root", "boss")}
    before = _snapshot(env)

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("disk full")
    monkeypatch.setattr(AccountStore, "_write_audit", staticmethod(broken))
    for name in _ADMIN_ENDPOINTS:
        if name in ("system", "unannounce", "delete-announcement"):  # nothing to write
            continue
        assert _call(env, name, headers["boss" if "boss" in ENDPOINTS[name][3] else "root"]).status_code == 503, name
    assert _snapshot(env) == before
    assert env.mailer.sent == [] and env.service.clear_cache_calls == 0


# --- sessions, password reset, MFA reset, status reason ---------------------------------------

def test_revoke_ends_every_session_of_the_account_only(env):
    first, second, other = _as(env, "target"), _as(env, "target"), _as(env, "member")
    resp = _call(env, "sessions", _as(env, "boss"))
    assert resp.json() == {"revoked": True, "id": env.ids["target"]}
    me = f"{_API}/auth/me"
    assert [env.client.get(me, headers=h).status_code for h in (first, second, other)] == [401, 401, 200]
    assert env.client.get(me, headers=_as(env, "target")).status_code == 200
    (entry,) = env.store.list_audit()[0]
    assert (entry.action, entry.actor, entry.target_username) == ("sessions-revoke", "boss", "target")


def test_password_reset_mail_works_and_the_code_stays_in_it(env, caplog):
    caplog.set_level(logging.DEBUG)
    resp = _call(env, "password", _as(env, "boss"))
    assert resp.status_code == 202 and resp.json() == {"status": "accepted", "id": env.ids["target"]}
    ((to, _, body),) = env.mailer.sent
    assert to == "target@example.com"
    code = re.search(r"\b(\d{8})\b", body).group(1)
    audit = env.client.get(f"{_API}/admin/audit", headers=_as(env, "boss")).text
    assert "password-reset-email" in audit
    for text in (resp.text, caplog.text, audit):
        assert code not in text and "target@example.com" not in text
    assert (code,) not in _sql(env, "SELECT code_hash FROM account_codes")
    done = env.client.post(f"{_API}/auth/reset-password", json={
        "email": "target@example.com", "code": code, "new_password": "Another-Horse-Battery-7"})
    assert done.status_code == 200


def test_password_reset_is_limited_per_account(env):
    headers = _as(env, "boss")
    assert _call(env, "password", headers).status_code == 202
    again = _call(env, "password", headers)
    assert again.status_code == 429 and int(again.headers["Retry-After"]) > 0
    assert len(env.mailer.sent) == 1 and _actions(env) == ["password-reset-email"]


@pytest.mark.parametrize("state, word", [("inactive", "pasif"), ("unverified", "doğrulanmamış")])
def test_no_reset_mail_for_inactive_or_unverified(env, state, word):
    column = "is_active = 0" if state == "inactive" else "email_verified_at = NULL"
    _sql(env, f"UPDATE users SET {column} WHERE id = ?", env.ids["target"])
    resp = _call(env, "password", _as(env, "boss"))
    assert resp.status_code == 409 and _err(resp) == "password-reset-not-allowed"
    assert word in resp.json()["detail"]
    assert env.mailer.sent == [] and _actions(env) == []
    assert _sql(env, "SELECT * FROM account_codes") == []


def test_account_disabled_during_a_password_reset(env, monkeypatch):
    target = env.ids["target"]
    headers = _as(env, "boss")
    _change_after_first_read(env, monkeypatch, target, lambda: env.store.set_active(target, False))
    resp = _call(env, "password", headers)
    assert resp.status_code == 409 and _err(resp) == "password-reset-not-allowed"
    assert env.mailer.sent == []


def test_reset_mail_goes_to_the_address_of_the_moment(env, monkeypatch):
    target = env.ids["target"]
    headers = _as(env, "boss")
    _change_after_first_read(env, monkeypatch, target, lambda: _sql(
        env, "UPDATE users SET email = 'new@example.com' WHERE id = ?", target))
    assert _call(env, "password", headers).status_code == 202
    assert [m[0] for m in env.mailer.sent] == ["new@example.com"]


def test_password_reset_without_mail_delivery(env):
    env.app.state.mailer = FakeMailer(configured=False)
    resp = _call(env, "password", _as(env, "boss"))
    assert resp.status_code == 503 and _err(resp) == "email-not-configured"
    assert _actions(env) == [] and _sql(env, "SELECT * FROM account_codes") == []


def test_mfa_reset_removes_everything_and_tells_the_owner(env):
    target = env.ids["target"]
    session = _as(env, "target")
    _enable_mfa(env, target)
    resp = _call(env, "mfa", _as(env, "boss"))
    assert resp.json() == {"mfa_reset": True, "id": target, "email_delivery": "configured"}
    assert _sql(env, "SELECT * FROM mfa_credentials") == _sql(env, "SELECT * FROM mfa_recovery_codes") == []
    assert env.client.get(f"{_API}/auth/me", headers=session).status_code == 401
    assert "access_token" in _login(env, "target").json()  # the password alone signs in again
    assert [m[0] for m in env.mailer.sent] == ["target@example.com"]
    assert _actions(env) == ["mfa-reset"]


def test_mfa_reset_without_mfa_or_mail(env):
    headers = _as(env, "boss")
    resp = _call(env, "mfa", headers)
    assert resp.status_code == 409 and _err(resp) == "mfa-state"
    _enable_mfa(env, env.ids["target"])
    env.app.state.mailer = FakeMailer(configured=False)
    assert _call(env, "mfa", headers).json()["email_delivery"] == "not_configured"
    assert env.store.get_mfa(env.ids["target"]) is None


def test_status_reason_is_recorded(env):
    path = f"{_API}/admin/users/{env.ids['target']}/status"
    headers = _as(env, "boss")
    for body, detail in [
        ({"is_active": False, "reason": "  Ayrıldı  "}, "active->inactive; reason=Ayrıldı"),
        ({"is_active": True, "reason": "ş" * 120}, "inactive->active; reason=" + "ş" * 120),
        ({"is_active": False, "reason": "  "}, "active->inactive"),
        ({"is_active": True}, "inactive->active"),
    ]:
        assert env.client.post(path, json=body, headers=headers).status_code == 200
        assert env.store.list_audit()[0][0].detail == detail


@pytest.mark.parametrize("reason", ["a" * 121, "iki\nsatır", "a\rb", "a\x00b", "a\u2028b"])
def test_bad_status_reason_is_422(env, reason):
    resp = env.client.post(f"{_API}/admin/users/{env.ids['target']}/status",
                           json={"is_active": False, "reason": reason}, headers=_as(env, "boss"))
    assert resp.status_code == 422 and env.store.get_by_id(env.ids["target"]).is_active


# --- cache -----------------------------------------------------------------------------------

def test_cache_clear_is_audited_and_the_admin_key_still_works(build):
    env = build(auth_enabled=True, api_keys=[_API_KEY], admin_api_keys=[_ADMIN_KEY])
    url = f"{_API}/cache?confirm=true"
    assert env.client.delete(url, headers={"X-Admin-API-Key": _ADMIN_KEY}).status_code == 200
    assert env.service.clear_cache_calls == 1 and _actions(env) == []
    root = _as(env, "root")
    assert env.client.delete(f"{_API}/cache", headers=root).status_code == 400
    assert _actions(env) == []
    assert env.client.delete(url, headers=root).status_code == 200
    assert _actions(env) == ["cache-clear"]


# --- system status -----------------------------------------------------------------------------

def test_system_status_content(build):
    env = build(smtp_password="smtp-hush-hush", provider_key_encryption_key=None)
    resp = _call(env, "system", _as(env, "root"))
    body = resp.json()
    assert set(body) == {
        "version", "uptime_seconds", "schema_version", "database_size_bytes", "providers",
        "ai_enabled", "email_delivery", "admin_mfa_required", "registration", "cache",
        "accounts_by_role",
    }
    assert body["accounts_by_role"] == {"user": 2, "analyst": 1, "admin": 2}
    assert body["schema_version"] == store_module.SCHEMA_VERSION == 12
    assert body["database_size_bytes"] == env.path.stat().st_size
    assert body["uptime_seconds"] >= 0 and body["cache"]["entries"] == 3
    assert body["providers"] == [{"name": "VirusTotal", "configured": False}]
    assert body["registration"] == {"enabled": True, "locked_by_server": False}
    for hidden in ("accounts.db", str(env.path.parent), "@example.com", _JWT, "smtp-hush-hush", "$argon2"):
        assert hidden not in resp.text
    assert _actions(env) == []


# --- registration ---------------------------------------------------------------------------------

def _register(env, name="yeni"):
    return env.client.post(f"{_API}/auth/register", json={
        "username": name, "email": f"{name}@example.com", "password": _PASSWORD})


def _set_registration(env, enabled, headers):
    return env.client.put(f"{_API}/admin/settings/registration", json={"enabled": enabled}, headers=headers)


def test_closing_registration(env):
    assert _register(env, "bekleyen").status_code == 202
    code = re.search(r"\b(\d{8})\b", env.mailer.sent[-1][2]).group(1)
    root = _as(env, "root")
    assert _set_registration(env, False, root).json() == {"enabled": False, "locked_by_server": False}
    # Visitors can tell before they fill in the form.
    status = env.client.get(f"{_API}/auth/registration")
    assert status.status_code == 200 and status.json()["registration_enabled"] is False
    refused = _register(env)
    assert refused.status_code == 403 and _err(refused) == "registration-closed"
    assert "kapatıldı" in refused.json()["detail"]
    assert env.store.get_by_username("yeni") is None
    # A taken e-mail gets the same answer: nothing leaks, no notice is sent.
    sent = len(env.mailer.sent)
    assert _err(_register(env, "target")) == "registration-closed" and len(env.mailer.sent) == sent
    # A registration made before still finishes, with a new code too.
    _sql(env, "UPDATE account_codes SET created_at = created_at - 100")
    email = {"email": "bekleyen@example.com"}
    assert env.client.post(f"{_API}/auth/resend-verification", json=email).status_code == 202
    assert len(env.mailer.sent) == sent + 1
    code = re.search(r"\b(\d{8})\b", env.mailer.sent[-1][2]).group(1)
    assert env.client.post(f"{_API}/auth/verify-email", json={**email, "code": code}).status_code == 200
    assert _set_registration(env, False, root).status_code == 200  # no change, no record
    assert _set_registration(env, True, root).json()["enabled"] is True
    assert env.client.get(f"{_API}/auth/registration").json()["registration_enabled"] is True
    assert _register(env).status_code == 202
    assert [r.detail for r in env.store.list_audit(actions=["registration"])[0]] == ["closed->open", "open->closed"]


def test_registration_closed_by_the_environment_stays_closed(build):
    env = build(registration_enabled=False)
    root = _as(env, "root")
    resp = _set_registration(env, True, root)
    assert resp.status_code == 409 and _err(resp) == "registration-locked"
    assert _set_registration(env, False, root).json() == {"enabled": False, "locked_by_server": True}
    assert env.client.get(f"{_API}/auth/registration").json()["registration_enabled"] is False
    assert _register(env).status_code == 404


def test_registration_closed_between_check_and_write(env, monkeypatch):
    env.store.set_registration_open(False, audit=AuditEntry("root", None, "registration"))
    monkeypatch.setattr(env.store, "registration_open", lambda: True)  # the stale check
    resp = _register(env)
    assert resp.status_code == 403 and _err(resp) == "registration-closed"
    assert env.store.get_by_username("yeni") is None


# --- announcement ------------------------------------------------------------------------------------

def _utc(at):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))


def _announce(env, headers, **body):
    return env.client.put(f"{_API}/admin/announcement", headers=headers,
                          json={"message": "Bakım", "level": "info", **body})


def test_announcement_lifecycle(env):
    boss, member = _as(env, "boss"), _as(env, "member")
    url = f"{_API}/announcement"
    assert env.client.get(url, headers=member).json() == {"announcement": None}
    until = _utc(time.time() + 3600)
    text = "<b>Bakım</b> 22:00 🚧"
    saved = _announce(env, boss, message=f"  {text}  ", level="warning", expires_at=until)
    assert saved.status_code == 200
    shown = env.client.get(url, headers=member).json()["announcement"]
    assert (shown["message"], shown["level"], shown["expires_at"]) == (text, "warning", until)
    assert set(shown) == {"message", "level", "expires_at", "updated_at"}
    # One at a time: a new one replaces it.
    assert _announce(env, _as(env, "boss2"), message="Yeni").status_code == 200
    assert env.client.get(url, headers=member).json()["announcement"]["message"] == "Yeni"
    assert _sql(env, "SELECT COUNT(*) FROM announcements WHERE is_current = 1") == [(1,)]
    remove = f"{_API}/admin/announcement"
    assert env.client.delete(remove, headers=boss).json() == {"cleared": True}
    assert env.client.delete(remove, headers=boss).json() == {"cleared": False}
    assert env.client.get(url, headers=member).json() == {"announcement": None}
    assert _actions(env) == ["announcement-clear", "announcement-set", "announcement-set"]
    assert all("Bakım" not in (r.detail or "") for r in env.store.list_audit()[0])


def test_expired_announcement_is_not_shown(env):
    assert _announce(env, _as(env, "boss"), expires_at=_utc(time.time() + 60)).status_code == 200
    _sql(env, "UPDATE announcements SET expires_at = ?", int(time.time()) - 1)
    assert env.client.get(f"{_API}/announcement", headers=_as(env, "member")).json() == {"announcement": None}


@pytest.mark.parametrize("body", [
    {"message": ""}, {"message": "   "}, {"message": "a" * 301}, {"message": "a\x00b"},
    {"message": "a\tb"}, {"message": "a\u202eb"}, {"level": "error"}, {"level": None},
    {"expires_at": "2020-01-01T00:00:00Z"}, {"expires_at": "yarın"},
    {"expires_at": "2099-13-01T00:00:00Z"}, {"expires_at": "2099-01-01T00:00:00+03:00"},
    {"extra": 1},
])
def test_bad_announcement_is_422(env, body):
    assert _announce(env, _as(env, "boss"), **body).status_code == 422
    assert env.store.get_announcement() is None


def test_longest_announcement_fits(env):
    assert _announce(env, _as(env, "boss"), message="ğ" * 299 + "🚧").status_code == 200


# --- audit export ----------------------------------------------------------------------------------------

def _rows(resp):
    text = resp.content.decode("utf-8")
    assert text.startswith("\ufeff")
    return list(csv.DictReader(io.StringIO(text[1:])))


def _export(env, headers, **params):
    return env.client.get(f"{_API}/admin/audit/export", headers=headers, params=params)


def test_export_filters_and_records_itself(env):
    env.store.record_audit(AuditEntry("root", None, "role", "user->analyst"), env.ids["target"])
    env.store.record_audit(AuditEntry("root", None, "status", "şğı"), env.ids["target"])
    root = _as(env, "root")
    resp = _export(env, root, action="status")
    assert resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"]
    assert resp.headers["X-Audit-Export-Truncated"] == "false"
    assert resp.headers["X-Audit-Export-Total"] == "1"
    (row,) = _rows(resp)
    assert (row["action"], row["detail"], row["target_username"]) == ("status", "şğı", "target")
    last = env.store.list_audit()[0][0]
    assert (last.action, last.actor, last.detail) == ("audit-export", "root", "rows=1 total=1")
    assert _export(env, root, action="nope").status_code == 422
    assert _export(env, root, since="2026-01-02T00:00:00Z", until="2026-01-01T00:00:00Z").status_code == 422
    assert [r["action"] for r in _rows(_export(env, root))] == ["audit-export", "status", "role"]


def test_export_keeps_the_newest_rows(env, monkeypatch):
    monkeypatch.setattr(store_module, "AUDIT_EXPORT_MAX", 3)
    for i in range(5):
        env.store.record_audit(AuditEntry("root", None, "role", f"n{i}"), None)
    resp = _export(env, _as(env, "root"))
    assert [r["detail"] for r in _rows(resp)] == ["n4", "n3", "n2"]
    assert resp.headers["X-Audit-Export-Truncated"] == "true"
    assert resp.headers["X-Audit-Export-Total"] == "5"


def test_export_limit_is_ten_thousand(env):
    assert store_module.AUDIT_EXPORT_MAX == 10_000
    conn = sqlite3.connect(env.path)
    conn.executemany("INSERT INTO admin_audit (at, actor, action, detail) VALUES (?, 'x', 'role', ?)",
                     [(i, str(i)) for i in range(10_005)])
    conn.commit()
    conn.close()
    resp = _export(env, _as(env, "root"))
    rows = _rows(resp)
    assert len(rows) == 10_000 and rows[0]["detail"] == "10004" and rows[-1]["detail"] == "5"
    assert resp.headers["X-Audit-Export-Truncated"] == "true"


@pytest.mark.parametrize("text", [
    "=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1", "  =1", "x;=1", "x,=1", 'x;"=1', "\uff1d1", "x\n=1"])
def test_export_defuses_formulas(env, text):
    env.store.record_audit(AuditEntry("root", None, "status", text), None)
    (row,) = _rows(_export(env, _as(env, "root"), action="status"))
    # Whatever separator a spreadsheet splits on, no cell starts a formula.
    for cell in re.split(r"[;,\t\r\n]", row["detail"]):
        assert not re.match(r"[\s\"]*[=+\-@\uff1d]", cell), row["detail"]


def test_export_leaves_ordinary_text_alone(env):
    text = "active->inactive; reason=Ayrıldı"
    env.store.record_audit(AuditEntry("root", None, "status", text), None)
    assert _rows(_export(env, _as(env, "root"), action="status"))[0]["detail"] == text


# --- CORS and rate limits -----------------------------------------------------------------------------------

def test_browser_may_put_and_read_the_export_headers(env):
    preflight = env.client.options(f"{_API}/admin/announcement", headers={
        "Origin": _ORIGIN, "Access-Control-Request-Method": "PUT",
        "Access-Control-Request-Headers": "authorization,content-type"})
    assert preflight.status_code == 200
    assert "PUT" in preflight.headers["access-control-allow-methods"]
    resp = env.client.get(f"{_API}/admin/audit/export", headers={**_as(env, "root"), "Origin": _ORIGIN})
    exposed = resp.headers["access-control-expose-headers"].lower()
    assert "x-audit-export-truncated" in exposed and "x-audit-export-total" in exposed


@pytest.mark.parametrize("name", ["sessions", "password", "mfa", "export"])
def test_rate_limit(build, name):
    env = build(rate_limit_enabled=True, account_rate_limit_per_minute=2)
    statuses = [_call(env, name, {}).status_code for _ in range(3)]
    assert statuses == [401, 401, 429]


# --- v10 -> v11 ------------------------------------------------------------------------------------------------

def test_v11_adds_two_tables_and_changes_nothing_else(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    with monkeypatch.context() as old:  # a file exactly as the v10 release left it
        old.setattr(store_module, "SCHEMA_VERSION", 10)
        AccountStore(path)._connect(create=True).close()
    conn = sqlite3.connect(path)
    conn.executescript("""
        INSERT INTO users (id, username, email, password_hash, role, is_active, email_verified_at,
                           created_at, updated_at, requested_role, sessions_valid_after, last_login_at)
            VALUES (1, 'ada', 'ada@example.com', 'h1', 'admin', 1, 5, 1, 2, NULL, 7, 8),
                   (2, 'bob', 'bob@example.com', 'h2', 'user', 0, NULL, 3, 4, 'analyst', NULL, NULL);
        INSERT INTO account_codes (user_id, purpose, code_hash, created_at, expires_at)
            VALUES (2, 'email_verification', 'd', 1, 2);
        INSERT INTO provider_keys (user_id, provider, nonce, ciphertext, status, updated_at, fingerprint)
            VALUES (1, 'crowdsec', x'01', x'02', 'verified', 3, 'f');
        INSERT INTO username_reservations VALUES ('held', 99);
        INSERT INTO admin_audit (at, actor, action, detail) VALUES (1, 'root', 'role', 'x');
        INSERT INTO mfa_credentials VALUES (1, x'03', x'04', 1, 2, 3);
        INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (1, 'r');
        INSERT INTO mfa_failures VALUES ('s', 1);
        INSERT INTO account_notices VALUES (1, 'k', 1);
    """)

    def schema_and_data():
        master = conn.execute("SELECT type, name, sql FROM sqlite_master ORDER BY name").fetchall()
        tables = [m[1] for m in master if m[0] == "table"]
        return master, {t: conn.execute(f'SELECT * FROM "{t}" ORDER BY 1').fetchall() for t in tables}

    assert conn.execute("PRAGMA user_version").fetchone() == (10,)
    master, data = schema_and_data()
    assert all(data[t] for t in data)  # every table holds something to lose
    conn.close()

    with monkeypatch.context() as old:  # this step alone (v12 has its own test)
        old.setattr(store_module, "SCHEMA_VERSION", 11)
        assert AccountStore(path).registration_open() is True
    conn = sqlite3.connect(path)
    try:
        new_master, new_data = schema_and_data()
        assert conn.execute("PRAGMA user_version").fetchone() == (11,)
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        added = {"app_settings", "announcement", "sqlite_autoindex_app_settings_1"}
        assert [m for m in new_master if m[1] not in added] == master
        assert {t: rows for t, rows in new_data.items() if t not in added} == data
        with pytest.raises(sqlite3.IntegrityError):  # one announcement at most
            conn.execute("INSERT INTO announcement VALUES (2, 'x', 'info', NULL, 1)")
    finally:
        conn.close()
