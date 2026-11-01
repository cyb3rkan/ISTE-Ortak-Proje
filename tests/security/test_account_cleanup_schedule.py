"""Never-verified accounts are removed on a schedule, not only when someone
else registers."""
from __future__ import annotations

import asyncio

import importlib

app_module = importlib.import_module("ioc_enricher.web.api.app")
from ioc_enricher.web.api.security.account_store import (
    UNVERIFIED_ACCOUNT_TTL_SECONDS,
    AccountStore,
)


def test_purge_removes_expired_unverified_only(tmp_path) -> None:
    now = [1_000_000.0]
    store = AccountStore(tmp_path / "a.db", clock=lambda: now[0])
    old = store.create_user(username="eski", email="eski@example.com", password_hash="h")
    kept = store.create_user(username="dogrulu", email="dogrulu@example.com", password_hash="h")
    with store._connect(create=False) as conn:
        conn.execute("UPDATE users SET email_verified_at = 1 WHERE id = ?", (kept.id,))
    now[0] += UNVERIFIED_ACCOUNT_TTL_SECONDS + 1
    assert store.purge_expired() == 1
    assert store.get_by_id(old.id) is None
    assert store.get_by_id(kept.id) is not None


def test_purge_without_database_is_a_noop(tmp_path) -> None:
    store = AccountStore(tmp_path / "missing.db")
    assert store.purge_expired() == 0
    assert not (tmp_path / "missing.db").exists()


def test_cleanup_loop_calls_purge_periodically() -> None:
    calls = []

    class _Store:
        def purge_expired(self) -> int:
            calls.append(1)
            if len(calls) >= 2:
                raise asyncio.CancelledError
            return 0

    async def run() -> None:
        try:
            await app_module._account_cleanup_loop(_Store(), interval_seconds=0.01)
        except asyncio.CancelledError:
            pass

    asyncio.run(run())
    assert len(calls) == 2
