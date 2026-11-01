"""A stored hash made with weaker Argon2 parameters is upgraded at the next
successful login; a failed login never rewrites it."""
from __future__ import annotations

from argon2 import PasswordHasher

from ioc_enricher.web.api.security.account_store import AccountStore
from ioc_enricher.web.api.security.password import needs_rehash, verify_password
from ioc_enricher.web.api.security.user_auth import authenticate_user
from ioc_enricher.web.settings import WebSettings

_PW = "Kirmizi.Elma!Agac9"


def _store_with_weak_hash(tmp_path):
    store = AccountStore(tmp_path / "accounts.db")
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(_PW)
    record = store.create_user(username="ayse", email="ayse@example.com", password_hash=weak)
    with store._connect(create=False) as conn:  # mark verified
        conn.execute("UPDATE users SET email_verified_at = 1 WHERE id = ?", (record.id,))
    return store, record, weak


def test_successful_login_upgrades_weak_hash(tmp_path) -> None:
    store, record, weak = _store_with_weak_hash(tmp_path)
    user = authenticate_user(WebSettings(), store, "ayse", _PW)
    assert user is not None
    stored = store.get_by_id(record.id).password_hash
    assert stored != weak
    assert not needs_rehash(stored)
    assert verify_password(_PW, stored)


def test_failed_login_does_not_touch_hash(tmp_path) -> None:
    store, record, weak = _store_with_weak_hash(tmp_path)
    assert authenticate_user(WebSettings(), store, "ayse", "wrong-password-value") is None
    assert store.get_by_id(record.id).password_hash == weak


def test_update_is_skipped_if_password_changed_meanwhile(tmp_path) -> None:
    store, record, weak = _store_with_weak_hash(tmp_path)
    assert store.upgrade_password_hash(record.id, "not-the-current-hash", "new") is False
    assert store.get_by_id(record.id).password_hash == weak
