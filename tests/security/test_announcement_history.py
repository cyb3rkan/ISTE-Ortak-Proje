"""Announcement history: one active, the rest kept; read marks; the v12 migration."""
from __future__ import annotations

import sqlite3
import time

import pytest

from ioc_enricher.web.api.security import account_store as store_module
from ioc_enricher.web.api.security.account_store import AccountStore

from .test_admin_levels_api import (  # noqa: F401 (fixtures)
    _API, _actions, _announce, _as, _err, _sql, _utc, build, env, hashes,
)

_LIST, _READ, _ONE = f"{_API}/announcements", f"{_API}/announcements/read", f"{_API}/admin/announcements"


def _history(env, headers):
    resp = env.client.get(_LIST, headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _statuses(body):
    return [(a["message"], a["status"]) for a in body["announcements"]]


def test_history_keeps_what_was_published(env):
    boss, member = _as(env, "boss"), _as(env, "member")
    assert _history(env, member) == {"announcements": [], "unread_count": 0}
    _announce(env, boss, message="bir", expires_at=_utc(time.time() + 60))
    _sql(env, "UPDATE announcements SET expires_at = ?", int(time.time()) - 1)
    _announce(env, boss, message="iki", level="warning")
    _announce(env, boss, message="üç")
    assert env.client.delete(f"{_API}/admin/announcement", headers=boss).json() == {"cleared": True}
    _announce(env, boss, message="dört")
    body = _history(env, member)
    # An announcement that had already expired was not replaced by the next one.
    assert _statuses(body) == [
        ("dört", "active"), ("üç", "removed"), ("iki", "replaced"), ("bir", "expired")]
    newest, removed, replaced, expired = body["announcements"]
    assert set(newest) == {"id", "message", "level", "published_at", "expires_at", "ended_at",
                           "status", "read"}
    assert newest["ended_at"] is None and expired["ended_at"] is None
    assert removed["ended_at"] and replaced["ended_at"] and replaced["level"] == "warning"
    assert body["unread_count"] == 3  # a removed one asks for no attention
    assert _sql(env, "SELECT COUNT(*) FROM announcements WHERE is_current = 1") == [(1,)]


@pytest.mark.parametrize("who", ["member", "soc", "boss"])
def test_read_mark_is_per_account_and_never_moves_back(env, who):
    boss = _as(env, "boss")
    for text in ("bir", "iki", "üç"):
        _announce(env, boss, message=text)
    headers = _as(env, who)
    ids = [a["id"] for a in _history(env, headers)["announcements"]]
    mark = lambda i: env.client.post(_READ, headers=headers, json={"up_to_id": i}).json()  # noqa: E731
    assert mark(ids[1]) == {"unread_count": 1}
    assert [a["read"] for a in _history(env, headers)["announcements"]] == [False, True, True]
    assert mark(ids[2]) == {"unread_count": 1}
    assert mark(2**63 - 1) == {"unread_count": 0}
    assert _history(env, _as(env, "target"))["unread_count"] == 3
    # An id beyond the newest does not hide what comes later.
    _announce(env, boss, message="dört")
    assert _history(env, headers)["unread_count"] == 1


def test_env_admin_has_no_read_mark_and_no_error(env):
    _announce(env, _as(env, "boss"))
    root = _as(env, "root")
    body = _history(env, root)
    assert body["unread_count"] is None and body["announcements"][0]["read"] is None
    resp = env.client.post(_READ, headers=root, json={"up_to_id": 1})
    assert (resp.status_code, resp.json()) == (200, {"unread_count": None})
    assert _sql(env, "SELECT COUNT(*) FROM announcement_reads") == [(0,)]


def test_announcements_from_before_the_account_are_not_unread(env):
    _announce(env, _as(env, "boss"))
    _sql(env, "UPDATE announcements SET published_at = published_at - 100")
    assert _history(env, _as(env, "member"))["unread_count"] == 0


def test_only_the_newest_fifty_are_returned(env):
    conn = sqlite3.connect(env.path)
    conn.executemany("INSERT INTO announcements (message, level, published_at) VALUES (?, 'info', ?)",
                     [(str(i), int(time.time()) + 5) for i in range(55)])
    conn.commit()
    conn.close()
    body = _history(env, _as(env, "member"))
    assert [a["message"] for a in body["announcements"]] == [str(i) for i in range(54, 4, -1)]
    assert body["unread_count"] == 50


@pytest.mark.parametrize("body", [{}, {"up_to_id": 0}, {"up_to_id": 2**63}, {"up_to_id": 1, "x": 1}])
def test_bad_read_mark_is_422(env, body):
    assert env.client.post(_READ, headers=_as(env, "member"), json=body).status_code == 422


def test_permanent_delete(env):
    boss = _as(env, "boss")
    _announce(env, boss, message="gizli metin")
    _announce(env, boss, message="aktif")
    active, old = [a["id"] for a in _history(env, boss)["announcements"]]
    for number in (old, active):
        resp = env.client.delete(f"{_ONE}/{number}", headers=boss)
        assert (resp.status_code, resp.json()) == (200, {"deleted": True, "id": number})
        assert env.client.delete(f"{_ONE}/{number}", headers=boss).status_code == 404
    assert _history(env, boss)["announcements"] == []
    assert env.store.get_announcement() is None
    records = env.store.list_audit()[0]
    assert [(r.action, r.detail) for r in records[:2]] == [
        ("announcement-delete", f"id={active}"), ("announcement-delete", f"id={old}")]
    assert all("gizli" not in (r.detail or "") for r in records)
    # A deleted id is never used again, so an old read mark hides nothing.
    _announce(env, boss, message="yeni")
    assert _history(env, boss)["announcements"][0]["id"] > active


def test_expired_announcement_is_not_removed(env):
    boss = _as(env, "boss")
    _announce(env, boss)
    _sql(env, "UPDATE announcements SET expires_at = ?", int(time.time()) - 1)
    assert env.client.delete(f"{_API}/admin/announcement", headers=boss).json() == {"cleared": False}
    assert _statuses(_history(env, boss)) == [("Bakım", "expired")]
    assert _actions(env) == ["announcement-set"]


def test_a_demoted_manager_deletes_nothing(env):
    boss = _as(env, "boss")
    _announce(env, boss)
    entry = store_module.AuditEntry("boss", env.ids["boss"], "announcement-delete")
    _sql(env, "UPDATE users SET role = 'user' WHERE id = ?", env.ids["boss"])
    assert env.store.delete_announcement(1, actor_id=env.ids["boss"], audit=entry) is False
    assert env.client.delete(f"{_ONE}/1", headers=boss).status_code in (401, 403)
    assert env.store.get_announcement() is not None


def test_failed_audit_write_undoes_the_change(env, monkeypatch):
    boss = _as(env, "boss")
    _announce(env, boss)
    before = _sql(env, "SELECT * FROM announcements")

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("disk full")
    monkeypatch.setattr(AccountStore, "_write_audit", staticmethod(broken))
    for path in (f"{_ONE}/1", f"{_API}/admin/announcement"):
        assert env.client.delete(path, headers=boss).status_code == 503
    assert _sql(env, "SELECT * FROM announcements") == before


# --- v11 -> v12 --------------------------------------------------------------------------

_NEW = {"announcements", "announcement_reads", "ai_usage", "ai_usage_total", "ai_comment_requests",
        "provider_usage_daily", "provider_quota"}


@pytest.fixture()
def v11(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    with monkeypatch.context() as old:
        old.setattr(store_module, "SCHEMA_VERSION", 11)
        AccountStore(path)._connect(create=True).close()
    conn = sqlite3.connect(path)
    conn.executescript("""
        INSERT INTO users (id, username, email, password_hash, role, created_at, updated_at)
            VALUES (1, 'ada', 'ada@example.com', 'h1', 'admin', 1, 2),
                   (2, 'bob', 'bob@example.com', 'h2', 'user', 3, 4);
        INSERT INTO provider_keys (user_id, provider, nonce, ciphertext, status, updated_at, fingerprint)
            VALUES (2, 'otx', x'01', x'02', 'verified', 3, 'f');
        INSERT INTO admin_audit (at, actor, action, detail) VALUES (1, 'root', 'role', 'x');
        INSERT INTO mfa_credentials VALUES (1, x'03', x'04', 1, 2, 3);
        INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (1, 'r');
        INSERT INTO app_settings VALUES ('registration', 'closed', 5);
    """)
    conn.close()
    return path


def _dump(path):
    conn = sqlite3.connect(path)
    try:
        master = conn.execute("SELECT name, type, sql FROM sqlite_master").fetchall()
        tables = {m[0] for m in master if m[1] == "table"}
        return (
            {m for m in master if m[0] not in _NEW | {"announcement"}
             and not any(f"autoindex_{t}_" in m[0] for t in _NEW)},
            {t: conn.execute(f'SELECT * FROM "{t}" ORDER BY 1').fetchall()
             for t in tables - {"sqlite_sequence"}},
        )
    finally:
        conn.close()


@pytest.mark.parametrize("expires", [None, 50])
def test_v12_moves_the_announcement_and_keeps_everything_else(v11, expires):
    conn = sqlite3.connect(v11)
    conn.execute("INSERT INTO announcement VALUES (1, 'Bakım; 22:00', 'warning', ?, 42)", (expires,))
    conn.commit()
    conn.close()
    schema, data = _dump(v11)
    store = AccountStore(v11)
    current = store.get_announcement()
    if expires is None:
        assert (current.message, current.level, current.updated_at) == ("Bakım; 22:00", "warning", 42)
    else:
        assert current is None  # long expired, but in the history
    assert store.registration_open() is False
    new_schema, new_data = _dump(v11)
    assert new_schema == schema
    del data["announcement"]
    assert {t: rows for t, rows in new_data.items() if t not in _NEW} == data
    assert new_data["announcements"] == [(1, "Bakım; 22:00", "warning", 42, expires, 1, None, None)]
    assert all(new_data[t] == [] for t in _NEW - {"announcements"})
    conn = sqlite3.connect(v11)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        with pytest.raises(sqlite3.IntegrityError):  # one current row at most
            conn.execute("INSERT INTO announcements (message, level, published_at, is_current) "
                         "VALUES ('x', 'info', 1, 1)")
    finally:
        conn.close()


def test_v12_without_an_announcement(v11):
    assert AccountStore(v11).announcement_history(None) == []


def test_deleting_an_account_deletes_its_new_records(v11):
    store = AccountStore(v11)
    store.get_by_id(2)
    conn = sqlite3.connect(v11)
    conn.executescript("""
        INSERT INTO announcement_reads VALUES (2, 1, 1);
        INSERT INTO ai_usage VALUES (2, '2026-12-30', 1);
        INSERT INTO ai_usage_total VALUES ('2026-12-30', 1, 10, 20);
        INSERT INTO ai_comment_requests VALUES ('r', 2, '2026-12-30', 1);
        INSERT INTO provider_usage_daily VALUES (2, 'otx', '2026-12-30', 3);
        INSERT INTO provider_quota (user_id, provider, used) VALUES (2, 'otx', 3);
    """)
    conn.close()
    assert store.delete_user(2) is not None
    _, data = _dump(v11)
    assert {t: len(data[t]) for t in _NEW - {"announcements"}} == {
        "announcement_reads": 0, "ai_usage": 0, "ai_usage_total": 1, "ai_comment_requests": 0,
        "provider_usage_daily": 0, "provider_quota": 0}
