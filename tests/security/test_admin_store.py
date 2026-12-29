"""
Account-store support for administrator security (schema v6): the persistent
admin audit log, deleting accounts, and TOTP two-factor credentials.

Audit rows are written in the same transaction as the change they record and
never hold an e-mail, password, code or secret. Fake data, temporary files.
"""
from __future__ import annotations

import sqlite3

import pytest

from ioc_enricher.web.api.security.account_store import (
    SCHEMA_VERSION,
    AccountStore,
    AuditEntry,
    UsernameTaken,
)


class _Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def clock() -> _Clock:
    return _Clock()


@pytest.fixture()
def store(tmp_path, clock) -> AccountStore:
    return AccountStore(tmp_path / "accounts.db", clock=clock)


def _user(store: AccountStore, username="ayse", email="ayse@example.com", role="user"):
    return store.create_user(username=username, email=email, password_hash="h1", role=role)


_BY_ROOT = AuditEntry(actor="root", actor_account_id=None, action="role", detail="user->analyst")


def test_schema_v6_creates_the_admin_tables(store, tmp_path):
    _user(store)
    assert SCHEMA_VERSION >= 6
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert {"admin_audit", "mfa_credentials", "mfa_recovery_codes", "mfa_failures"} <= names


# --- audit log ------------------------------------------------------------------------

def test_a_guarded_change_writes_its_audit_row(store, clock):
    target = _user(store)
    store.set_role(target.id, "analyst", audit=_BY_ROOT)
    entries, total = store.list_audit()
    assert total == 1
    entry = entries[0]
    assert (entry.actor, entry.actor_account_id, entry.target_id) == ("root", None, target.id)
    assert (entry.action, entry.detail, entry.at) == ("role", "user->analyst", int(clock.now))


def test_a_refused_change_writes_no_audit_row(store):
    admin = _user(store, "boss", "boss@example.com", role="admin")
    assert store.set_role(admin.id, "user", target_roles=("user", "analyst"), audit=_BY_ROOT) is None
    assert store.list_audit() == ([], 0)


def test_audit_row_rolls_back_with_its_change(store, monkeypatch):
    """The audit insert and the change are one transaction."""
    target = _user(store)

    def broken(conn, entry, target_id, now):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(AccountStore, "_write_audit", staticmethod(broken))
    with pytest.raises(Exception):
        store.set_role(target.id, "analyst", audit=_BY_ROOT)
    assert store.get_by_id(target.id).role == "user"


def test_audit_list_is_newest_first_and_paged(store, clock):
    target = _user(store)
    for n in range(5):
        clock.now += 1
        store.record_audit(
            AuditEntry(actor="root", actor_account_id=None, action=f"a{n}"), target.id
        )
    first, total = store.list_audit(limit=2, offset=0)
    second, _ = store.list_audit(limit=2, offset=2)
    last, _ = store.list_audit(limit=2, offset=4)
    assert total == 5
    assert [e.action for e in first + second + last] == ["a4", "a3", "a2", "a1", "a0"]


def test_audit_detail_is_bounded(store):
    target = _user(store)
    store.record_audit(
        AuditEntry(actor="root", actor_account_id=None, action="x", detail="d" * 5000), target.id
    )
    assert len(store.list_audit()[0][0].detail) <= 200


# --- deleting accounts ---------------------------------------------------------------

def test_delete_removes_the_account_and_its_dependants(store, tmp_path):
    target = _user(store)
    store.issue_code(target.id, "password_reset", "c", ttl_seconds=600)
    store.save_provider_key(target.id, "virustotal", b"n" * 12, b"c" * 32, last4="abcd")
    deleted = store.delete_user(target.id, audit=AuditEntry("root", None, "delete"))
    assert deleted is not None and deleted.username == "ayse"
    assert store.get_by_id(target.id) is None
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        for table in ("account_codes", "provider_keys"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
    finally:
        conn.close()
    assert [e.action for e in store.list_audit()[0]] == ["delete"]


def test_deleted_username_is_held_for_a_day(store, clock):
    """Nobody can re-register the name at once and impersonate the old account."""
    from ioc_enricher.web.api.security.account_store import UNVERIFIED_ACCOUNT_TTL_SECONDS

    target = _user(store)
    store.delete_user(target.id)
    with pytest.raises(UsernameTaken):
        store.create_user(username="AYSE", email="new@example.com", password_hash="h")
    clock.now += UNVERIFIED_ACCOUNT_TTL_SECONDS + 1
    store.create_user(username="ayse", email="new@example.com", password_hash="h")


def test_delete_guards_are_atomic(store):
    admin = _user(store, "boss", "boss@example.com", role="admin")
    assert store.delete_user(admin.id, target_roles=("user", "analyst")) is None
    me = _user(store, "me", "me@example.com")
    assert store.delete_user(me.id, not_username="me") is None
    assert store.get_by_id(admin.id) and store.get_by_id(me.id)
    assert store.list_audit() == ([], 0)


def test_delete_missing_account_is_none(store):
    assert store.delete_user(999) is None


# --- MFA credentials ---------------------------------------------------------------

def _enable(store, user, step=100, codes=("r1", "r2")):
    assert store.mfa_begin(user.id, b"n" * 12, b"c" * 32)
    assert store.mfa_activate(user.id, step, list(codes))


def test_mfa_starts_pending_and_is_enabled_by_activation(store):
    user = _user(store)
    assert store.mfa_begin(user.id, b"n" * 12, b"c" * 32)
    pending = store.get_mfa(user.id)
    assert pending is not None and not pending.enabled
    assert store.get_by_id(user.id).mfa_enabled is False
    assert store.mfa_activate(user.id, 100, ["r1"])
    assert store.get_mfa(user.id).enabled
    assert store.get_by_id(user.id).mfa_enabled is True


def test_setup_cannot_replace_an_enabled_secret(store):
    user = _user(store)
    _enable(store, user)
    assert store.mfa_begin(user.id, b"x" * 12, b"y" * 32) is False
    assert store.get_mfa(user.id).ciphertext == b"c" * 32


def test_a_new_setup_replaces_a_pending_one(store):
    user = _user(store)
    store.mfa_begin(user.id, b"n" * 12, b"c" * 32)
    assert store.mfa_begin(user.id, b"x" * 12, b"y" * 32)
    assert store.get_mfa(user.id).ciphertext == b"y" * 32


def test_activation_is_one_shot(store):
    user = _user(store)
    _enable(store, user)
    assert store.mfa_activate(user.id, 200, ["r9"]) is False


def test_each_time_step_is_accepted_once_and_never_an_older_one(store):
    user = _user(store)
    _enable(store, user, step=100)
    assert store.mfa_claim_step(user.id, 100) is False      # used by activation
    assert store.mfa_claim_step(user.id, 101) is True
    assert store.mfa_claim_step(user.id, 101) is False      # replay
    assert store.mfa_claim_step(user.id, 100) is False      # older step


def test_claim_step_needs_enabled_mfa(store):
    user = _user(store)
    store.mfa_begin(user.id, b"n" * 12, b"c" * 32)
    assert store.mfa_claim_step(user.id, 5) is False


def test_recovery_codes_are_single_use(store):
    user = _user(store)
    _enable(store, user, codes=("r1", "r2"))
    assert store.mfa_recovery_codes_left(user.id) == 2
    assert store.mfa_use_recovery_code(user.id, "r1") is True
    assert store.mfa_use_recovery_code(user.id, "r1") is False
    assert store.mfa_use_recovery_code(user.id, "nope") is False
    assert store.mfa_recovery_codes_left(user.id) == 1


def test_recovery_codes_belong_to_their_account(store):
    ayse, mehmet = _user(store), _user(store, "mehmet", "m@example.com")
    _enable(store, ayse, codes=("r1",))
    _enable(store, mehmet, codes=("r2",))
    assert store.mfa_use_recovery_code(mehmet.id, "r1") is False


def test_disable_removes_secret_and_recovery_codes(store):
    user = _user(store)
    _enable(store, user)
    assert store.mfa_disable(user.id, audit=AuditEntry("ayse", user.id, "mfa-disable"))
    assert store.get_mfa(user.id) is None
    assert store.mfa_recovery_codes_left(user.id) == 0
    assert store.get_by_id(user.id).mfa_enabled is False
    assert [e.action for e in store.list_audit()[0]] == ["mfa-disable"]


def test_mfa_rows_go_with_a_deleted_account(store, tmp_path):
    user = _user(store)
    _enable(store, user)
    store.delete_user(user.id)
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        for table in ("mfa_credentials", "mfa_recovery_codes"):
            assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
    finally:
        conn.close()


def test_failures_are_counted_per_subject_within_a_window(store, clock):
    for _ in range(3):
        store.mfa_record_failure("user:1")
    store.mfa_record_failure("user:2")
    assert store.mfa_recent_failures("user:1", window_seconds=900) == 3
    clock.now += 901
    assert store.mfa_recent_failures("user:1", window_seconds=900) == 0


# --- account notices (v7) ----------------------------------------------------------

def test_a_notice_is_claimed_once_per_cooldown(store, clock):
    user = _user(store)
    assert store.claim_notice(user.id, "duplicate_registration", cooldown_seconds=86_400)
    assert not store.claim_notice(user.id, "duplicate_registration", cooldown_seconds=86_400)
    clock.now += 86_401
    assert store.claim_notice(user.id, "duplicate_registration", cooldown_seconds=86_400)


def test_notice_kinds_and_accounts_are_independent(store):
    ayse, mehmet = _user(store), _user(store, "mehmet", "m@example.com")
    assert store.claim_notice(ayse.id, "duplicate_registration", cooldown_seconds=60)
    assert store.claim_notice(mehmet.id, "duplicate_registration", cooldown_seconds=60)
    assert store.claim_notice(ayse.id, "other", cooldown_seconds=60)


def test_notices_go_with_a_deleted_account(store, tmp_path):
    user = _user(store)
    store.claim_notice(user.id, "duplicate_registration", cooldown_seconds=60)
    store.delete_user(user.id)
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        assert conn.execute("SELECT COUNT(*) FROM account_notices").fetchone()[0] == 0
    finally:
        conn.close()
