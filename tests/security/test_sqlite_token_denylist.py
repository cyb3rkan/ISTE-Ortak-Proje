"""
Token revocation survives a restart without Redis (SQLite fallback).

Without ``IOC_WEB_REDIS_URL`` the denylist used to be a process-local dict:
a backend restart forgot every logout (a logged-out refresh token was usable
again until it expired, up to 7 days) and several workers each accepted the
same single-use refresh token once. With an account database configured the
app now keeps the denylist in a SQLite file next to it, shared by every
process on the host. Same interface and fail-closed rules as Redis.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.security.token_store import (
    InMemoryTokenDenylist,
    SqliteTokenDenylist,
    TokenStoreUnavailable,
    build_token_denylist,
)
from ioc_enricher.web.settings import WebSettings


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    return tmp_path / "data" / "token_denylist.db"


class TestSqliteTokenDenylist:
    def test_revocation_survives_a_new_instance(self, db: Path) -> None:
        SqliteTokenDenylist(db).revoke("jti-1", 60)
        assert SqliteTokenDenylist(db).is_revoked("jti-1") is True  # "restart"

    def test_consume_is_single_use_across_instances(self, db: Path) -> None:
        worker_a, worker_b = SqliteTokenDenylist(db), SqliteTokenDenylist(db)
        assert worker_a.consume("jti-2", 60) is True
        assert worker_b.consume("jti-2", 60) is False
        assert worker_a.consume("jti-2", 60) is False

    def test_concurrent_consume_has_exactly_one_winner(self, db: Path) -> None:
        stores = [SqliteTokenDenylist(db) for _ in range(8)]
        results: list[bool] = []
        lock = threading.Lock()

        def run(store: SqliteTokenDenylist) -> None:
            ok = store.consume("jti-race", 60)
            with lock:
                results.append(ok)

        threads = [threading.Thread(target=run, args=(s,)) for s in stores]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert results.count(True) == 1

    def test_revoked_token_cannot_be_consumed(self, db: Path) -> None:
        store = SqliteTokenDenylist(db)
        store.revoke("jti-3", 60)
        assert store.consume("jti-3", 60) is False

    def test_entries_expire(self, db: Path) -> None:
        now = [1_000.0]
        store = SqliteTokenDenylist(db, clock=lambda: now[0])
        store.revoke("jti-4", 10)
        assert store.is_revoked("jti-4") is True
        now[0] += 11
        assert store.is_revoked("jti-4") is False
        assert store.consume("jti-4", 10) is True

    def test_expired_rows_are_removed(self, db: Path) -> None:
        now = [1_000.0]
        store = SqliteTokenDenylist(db, clock=lambda: now[0])
        store.revoke("old", 5)
        now[0] += 10
        store.revoke("new", 5)
        with sqlite3.connect(db) as conn:
            rows = {r[0] for r in conn.execute("SELECT jti FROM revoked_tokens")}
        assert rows == {"new"}

    def test_empty_jti(self, db: Path) -> None:
        store = SqliteTokenDenylist(db)
        store.revoke("", 60)
        assert store.consume("", 60) is False
        assert store.is_revoked("") is False

    def test_reads_do_not_create_the_file(self, db: Path) -> None:
        assert SqliteTokenDenylist(db).is_revoked("anything") is False
        assert not db.exists()

    def test_unusable_database_fails_closed(self, tmp_path: Path) -> None:
        bad = tmp_path / "not-a-db.db"
        bad.write_bytes(b"this is not sqlite" * 100)
        store = SqliteTokenDenylist(bad)
        assert store.is_revoked("jti") is True
        with pytest.raises(TokenStoreUnavailable):
            store.consume("jti", 60)
        store.revoke("jti", 60)  # best effort: logged, never raised

    def test_backend_name(self, db: Path) -> None:
        assert SqliteTokenDenylist(db).backend_name() == "sqlite"


class TestBuild:
    def test_without_path_stays_in_memory(self) -> None:
        assert isinstance(build_token_denylist(None), InMemoryTokenDenylist)

    def test_with_path_uses_sqlite(self, db: Path) -> None:
        assert isinstance(build_token_denylist(None, sqlite_path=db), SqliteTokenDenylist)

    def test_app_puts_the_denylist_next_to_the_accounts_db(self, tmp_path: Path) -> None:
        settings = WebSettings(
            debug=True, dev_allow_unauthenticated=True,
            accounts_db_path=str(tmp_path / "accounts.db"),
        )
        app = create_app(settings)
        assert isinstance(app.state.token_denylist, SqliteTokenDenylist)
        assert app.state.token_denylist.path == tmp_path / "token_denylist.db"

    def test_app_without_accounts_db_stays_in_memory(self) -> None:
        app = create_app(WebSettings(debug=True, dev_allow_unauthenticated=True))
        assert isinstance(app.state.token_denylist, InMemoryTokenDenylist)
