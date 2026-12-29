"""
Admin panel data: audit target names, audit filters, last sign-in and MFA state.
"""
from __future__ import annotations

import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import get_args

import pytest

import ioc_enricher.web.api as web_api
from ioc_enricher.web.api.security import account_store as store_module
from ioc_enricher.web.api.security import totp
from ioc_enricher.web.api.security.account_store import (
    SCHEMA_VERSION, AccountStore, AccountStoreUnavailable, AuditAction, AuditEntry,
)

from .test_admin_mfa_api import _build as _build_with_mfa
from .test_admin_audit_api import (  # noqa: F401  (fixtures)
    _AUDIT, _AUTH, _PASSWORD, _USERS, _audit, _bearer, _boss, _register, _root, admin_hash, env,
)


def _epoch(text: str) -> int:
    return int(datetime.fromisoformat(text).timestamp())


def _login(client, username="ayse", password=_PASSWORD):
    return client.post(f"{_AUTH}/login", json={"username": username, "password": password})


def _user_row(client, root, user_id):
    return next(u for u in client.get(_USERS, headers=root).json()["users"] if u["id"] == user_id)


def _enable_mfa(client, headers):
    secret = client.post("/api/v1/me/mfa/setup", headers=headers,
                         json={"password": _PASSWORD}).json()["secret"]
    resp = client.post("/api/v1/me/mfa/activate", headers=headers,
                       json={"code": totp.code_at(secret, time.time())})
    assert resp.status_code == 200, resp.text
    return secret, resp.json()["recovery_codes"]


# --- migration --------------------------------------------------------------------------

def test_an_existing_database_keeps_its_accounts_and_records(tmp_path, monkeypatch):
    path = tmp_path / "accounts.db"
    with monkeypatch.context() as old:  # a file exactly as the v8 release left it
        old.setattr(store_module, "SCHEMA_VERSION", 8)
        AccountStore(path)._connect(create=True).close()
    conn = sqlite3.connect(path)
    conn.executescript("""
        INSERT INTO users (id, username, email, password_hash, role, created_at, updated_at)
            VALUES (5, 'eski', 'eski@example.com', 'h-old', 'analyst', 1, 2);
        INSERT INTO admin_audit (at, actor, target_id, action, detail)
            VALUES (10, 'admin', 5, 'role', 'user->analyst'),
                   (11, 'admin', 12, 'status', 'active->inactive'),
                   (12, 'admin', NULL, 'mfa-enable', NULL);
    """)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 8
    assert "last_login_at" not in [c[1] for c in conn.execute("PRAGMA table_info(users)")]
    conn.close()

    store = AccountStore(path)
    user = store.get_by_id(5)
    assert (user.username, user.role, user.password_hash, user.last_login_at) == (
        "eski", "analyst", "h-old", None)
    rows, total = store.list_audit()
    assert total == 3
    assert [(r.at, r.target_id, r.target_username, r.target_exists, r.detail) for r in rows] == [
        (12, None, None, False, None),
        (11, 12, None, False, "active->inactive"),
        (10, 5, "eski", True, "user->analyst"),
    ]
    conn = sqlite3.connect(path)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    conn.close()


# --- names of deleted accounts ----------------------------------------------------------

def test_a_deleted_account_keeps_its_name_in_the_log(env):
    client, app = env
    user_id = _register(client, app)
    root = _root(client)
    client.post(f"{_USERS}/{user_id}/role", headers=_boss(client, app), json={"role": "analyst"})
    before = _audit(client, root)["entries"][0]
    assert (before["target_username"], before["target_exists"]) == ("ayse", True)
    client.delete(f"{_USERS}/{user_id}", headers=root)
    entries = _audit(client, root)["entries"]
    assert [e["action"] for e in entries] == ["delete", "role"]
    assert {(e["target_id"], e["target_username"], e["target_exists"]) for e in entries} == {
        (user_id, "ayse", False)}


def test_deleting_ones_own_account_is_recorded(env):
    client, app = env
    user_id = _register(client, app)
    headers = _bearer(client, "ayse", _PASSWORD)
    wrong = client.request("DELETE", "/api/v1/me", headers=headers,
                           json={"current_password": "Wrong-Horse-Battery-9"})
    root = _root(client)
    assert wrong.status_code == 403 and _audit(client, root)["total"] == 0
    done = client.request("DELETE", "/api/v1/me", headers=headers,
                          json={"current_password": _PASSWORD})
    assert done.status_code == 200, done.text
    (entry,) = _audit(client, root)["entries"]
    assert entry["action"] == "account-self-delete" and entry["detail"] == "role=user"
    assert (entry["actor"], entry["actor_account_id"]) == ("ayse", user_id)
    assert (entry["target_id"], entry["target_username"], entry["target_exists"]) == (
        user_id, "ayse", False)


# --- last sign-in and MFA state ---------------------------------------------------------

def test_last_login_is_set_by_a_completed_login_only(env):
    client, app = env
    user_id = _register(client, app)
    root, store = _root(client), app.state.account_store
    assert _user_row(client, root, user_id)["last_login_at"] is None
    assert _login(client, password="wrong").status_code == 401
    assert _user_row(client, root, user_id)["last_login_at"] is None

    clock = [2_000_000_000]
    store._clock = lambda: clock[0]
    assert _login(client).status_code == 200
    assert _user_row(client, root, user_id)["last_login_at"] == "2033-05-18T03:33:20Z"
    clock[0] += 60
    assert _login(client, password="wrong").status_code == 401
    refreshed = client.post(f"{_AUTH}/refresh",
                            headers={"X-CSRF-Token": client.cookies.get("ioc_csrf_token")})
    assert refreshed.status_code == 200, refreshed.text
    assert store.get_by_id(user_id).last_login_at == 2_000_000_000


def test_a_half_finished_mfa_login_does_not_count(tmp_path, admin_hash):  # noqa: F811
    client, app = _build_with_mfa(tmp_path, admin_hash, require_admin_mfa=False)
    user_id = _register(client, app)
    root, store = _root(client), app.state.account_store
    headers = _bearer(client, "ayse", _PASSWORD)
    assert _user_row(client, root, user_id)["mfa_enabled"] is False
    secret, recovery = _enable_mfa(client, headers)

    store._run(lambda c: c.execute("UPDATE users SET last_login_at = 1000"))
    challenge = _login(client).json()
    assert challenge["mfa_required"] is True
    bad = client.post(f"{_AUTH}/login/mfa",
                      json={"mfa_token": challenge["mfa_token"], "recovery_code": "AAAA-AAAA-AAAA"})
    assert bad.status_code == 401
    assert store.get_by_id(user_id).last_login_at == 1000

    listing = client.get(_USERS, headers=root)
    assert _user_row(client, root, user_id)["mfa_enabled"] is True
    assert set(listing.json()["users"][0]) == {
        "id", "username", "email", "role", "email_verified", "is_active", "requested_role",
        "created_at", "mfa_enabled", "last_login_at"}
    assert secret not in listing.text and not any(code in listing.text for code in recovery)

    code = totp.code_at(secret, time.time() + totp.STEP_SECONDS)
    done = client.post(f"{_AUTH}/login/mfa",
                       json={"mfa_token": challenge["mfa_token"], "code": code})
    assert done.status_code == 200, done.text
    assert store.get_by_id(user_id).last_login_at > 1000


def test_a_login_survives_a_failure_to_note_it(env, monkeypatch):
    client, app = env
    _register(client, app)

    def broken(_user_id):
        raise AccountStoreUnavailable("locked")

    monkeypatch.setattr(app.state.account_store, "record_login", broken)
    assert _login(client).status_code == 200


# --- filters ----------------------------------------------------------------------------

@pytest.fixture()
def log(env):
    """Six records at known times; ids 1..6 in this order."""
    client, app = env
    store = app.state.account_store
    for at, actor_id, target, action in [
        ("2026-12-25T20:59:59Z", None, 7, "role"),
        ("2026-12-25T21:00:00Z", None, 7, "status"),
        ("2026-12-25T21:30:00Z", 7, 7, "mfa-enable"),   # 26 December, 00:30 in Türkiye
        ("2026-12-26T20:59:59Z", 7, 8, "role"),
        ("2026-12-26T21:00:00Z", None, 8, "role"),      # 27 December in Türkiye
        ("2026-12-27T10:00:00Z", None, 9, "delete"),
    ]:
        moment = _epoch(at)
        store._clock = lambda moment=moment: moment
        store.record_audit(AuditEntry("x", actor_id, action), target)
    store._clock = time.time
    return client, _root(client)


def _ids(page):
    return [e["id"] for e in page["entries"]]


def test_a_turkish_day_includes_the_half_hour_after_midnight(log):
    client, root = log
    page = _audit(client, root, since="2026-12-25T21:00:00.000Z", until="2026-12-26T21:00:00.000Z")
    assert _ids(page) == [4, 3, 2] and page["total"] == 3


@pytest.mark.parametrize("params, ids", [
    ({"action": "role"}, [5, 4, 1]),
    ({"action": ["role", "delete"]}, [6, 5, 4, 1]),
    ({"account_id": 7}, [4, 3, 2, 1]),
    ({"account_id": 7, "action": "role"}, [4, 1]),
    ({"since": "2026-12-26T21:00:00Z"}, [6, 5]),
    ({"until": "2026-12-25T21:00:00Z"}, [1]),
    ({"since": "2026-12-25T21:00:00.500Z", "until": "2026-12-25T21:30:00.500Z"}, [3]),
    ({"account_id": 99}, []),
])
def test_filters(log, params, ids):
    client, root = log
    page = _audit(client, root, **params)
    assert _ids(page) == ids and page["total"] == len(ids)


def test_filters_and_paging_work_together(log):
    client, root = log
    pages = [_audit(client, root, action="role", limit=2, offset=o) for o in (0, 2, 4)]
    assert [_ids(p) for p in pages] == [[5, 4], [1], []]
    assert {p["total"] for p in pages} == {3}


@pytest.mark.parametrize("params", [
    {"action": "nope"},
    {"action": ["role", "nope"]},
    {"action": "role' OR '1'='1"},
    {"action": ["role"] * 21},
    {"account_id": 0},
    {"account_id": "7 OR 1=1"},
    {"account_id": 2**63},
    {"since": "yesterday"},
    {"since": "2026-12-25"},
    {"since": "2026-02-30T00:00:00Z"},
    {"since": "2026-12-25T00:00:00+03:00"},
    {"until": "1766700000"},
    {"since": "2026-12-26T00:00:00Z", "until": "2026-12-25T00:00:00Z"},
    {"since": "2026-12-26T00:00:00Z", "until": "2026-12-26T00:00:00Z"},
])
def test_invalid_filters_are_refused(log, params):
    client, root = log
    assert client.get(_AUDIT, headers=root, params=params).status_code == 422


@pytest.mark.parametrize("role", ["user", "analyst"])
def test_only_administrators_read_the_panel(env, role):
    client, app = env
    _register(client, app, role=role)
    headers = _bearer(client, "ayse", _PASSWORD)
    assert client.get(_USERS, headers=headers).status_code == 403
    assert client.get(_AUDIT, headers=headers, params={"action": "role"}).status_code == 403


def test_every_recorded_action_can_be_filtered():
    """An action written somewhere but missing from the list could not be selected."""
    written = set()
    for path in Path(web_api.__file__).parent.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        if "AuditEntry" in source or "_entry(" in source:
            written |= set(re.findall(r'\baction="([a-z-]+)"', source))
            written |= set(re.findall(r'_entry\(\s*actor, "([a-z-]+)"', source))
            written |= set(re.findall(r'_audit\(user, "([a-z-]+)"', source))
    assert written == set(get_args(AuditAction))
