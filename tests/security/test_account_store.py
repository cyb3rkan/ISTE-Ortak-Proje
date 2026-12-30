"""
Unit tests for the SQLite account store: schema migrations, uniqueness,
single-use expiring codes with an attempt limit, and fail-closed behaviour.
"""
from __future__ import annotations

import sqlite3

import pytest

from ioc_enricher.web.api.security.account_store import (
    PURPOSE_EMAIL_VERIFICATION,
    PURPOSE_PASSWORD_RESET,
    SCHEMA_VERSION,
    AccountStore,
    AccountStoreUnavailable,
    EmailTaken,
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


def _user(store: AccountStore, username="ayse", email="ayse@example.com"):
    return store.create_user(username=username, email=email, password_hash="h1")


# --- migrations / lifecycle --------------------------------------------------

def test_read_paths_do_not_create_the_database(tmp_path):
    path = tmp_path / "accounts.db"
    store = AccountStore(path)
    assert store.get_by_username("ayse") is None
    assert store.get_by_email("ayse@example.com") is None
    assert not path.exists()


def test_first_write_creates_schema_at_current_version(store, tmp_path):
    _user(store)
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    finally:
        conn.close()


def test_reopening_keeps_existing_users(tmp_path, clock):
    path = tmp_path / "accounts.db"
    AccountStore(path, clock=clock).create_user(
        username="ayse", email="ayse@example.com", password_hash="h1"
    )
    again = AccountStore(path, clock=clock)
    record = again.get_by_username("ayse")
    assert record is not None and record.email == "ayse@example.com"


def test_newer_schema_is_refused_not_downgraded(tmp_path):
    path = tmp_path / "accounts.db"
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    conn.close()
    with pytest.raises(AccountStoreUnavailable):
        AccountStore(path).get_by_username("ayse")
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION + 1
    finally:
        conn.close()


def test_unusable_path_fails_closed(tmp_path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    store = AccountStore(blocker / "accounts.db")
    with pytest.raises(AccountStoreUnavailable):
        _user(store)


# --- users -------------------------------------------------------------------

def test_new_user_defaults(store):
    record = _user(store)
    assert record.role == "user"
    assert record.email_verified is False
    assert record.is_active is True


def test_username_unique_case_insensitive(store):
    _user(store)
    with pytest.raises(UsernameTaken):
        store.create_user(username="AYSE", email="other@example.com", password_hash="h")


def test_email_unique_case_insensitive(store):
    _user(store)
    with pytest.raises(EmailTaken):
        store.create_user(username="other", email="AYSE@example.com", password_hash="h")


def test_role_outside_allowed_set_is_rejected(store):
    with pytest.raises(ValueError):
        store.create_user(
            username="x1y", email="x@example.com", password_hash="h", role="root"
        )


def test_lookup_is_case_insensitive_but_returns_canonical_name(store):
    _user(store, username="Ayse")
    assert store.get_by_username("ayse").username == "Ayse"
    assert store.get_by_email("AYSE@EXAMPLE.COM").username == "Ayse"


# --- codes -------------------------------------------------------------------

def test_code_is_single_use(store):
    user = _user(store)
    assert store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "c1", ttl_seconds=600)
    assert store.verify_email(user.id, "c1", max_attempts=5) is True
    assert store.get_by_username("ayse").email_verified is True
    assert store.verify_email(user.id, "c1", max_attempts=5) is False


def test_code_expires(store, clock):
    user = _user(store)
    store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "c1", ttl_seconds=600)
    clock.now += 601
    assert store.verify_email(user.id, "c1", max_attempts=5) is False
    assert store.get_by_username("ayse").email_verified is False


def test_code_purpose_is_not_interchangeable(store):
    user = _user(store)
    store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "c1", ttl_seconds=600)
    assert store.verify_email(user.id, "c1", max_attempts=5) is False


def test_attempt_limit_burns_the_code(store):
    user = _user(store)
    store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "good", ttl_seconds=600)
    for _ in range(3):
        assert store.verify_email(user.id, "bad", max_attempts=3) is False
    # The right code no longer works once the attempts are used up.
    assert store.verify_email(user.id, "good", max_attempts=3) is False


def test_new_code_supersedes_old(store, clock):
    user = _user(store)
    store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "old", ttl_seconds=600)
    clock.now += 120
    assert store.issue_code(
        user.id, PURPOSE_EMAIL_VERIFICATION, "new", ttl_seconds=600, cooldown_seconds=60
    )
    assert store.verify_email(user.id, "old", max_attempts=5) is False
    assert store.verify_email(user.id, "new", max_attempts=5) is True


def test_cooldown_blocks_reissue(store):
    user = _user(store)
    assert store.issue_code(
        user.id, PURPOSE_EMAIL_VERIFICATION, "c1", ttl_seconds=600, cooldown_seconds=60
    )
    assert not store.issue_code(
        user.id, PURPOSE_EMAIL_VERIFICATION, "c2", ttl_seconds=600, cooldown_seconds=60
    )
    assert store.verify_email(user.id, "c1", max_attempts=5) is True


def test_reset_password_changes_hash_and_verifies_email(store):
    user = _user(store)
    store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "r1", ttl_seconds=600)
    assert store.reset_password(user.id, "r1", "h2", max_attempts=5) is True
    record = store.get_by_username("ayse")
    assert record.password_hash == "h2"
    assert record.email_verified is True
    assert store.reset_password(user.id, "r1", "h3", max_attempts=5) is False


def test_reset_password_wrong_code_keeps_hash(store):
    user = _user(store)
    store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "r1", ttl_seconds=600)
    assert store.reset_password(user.id, "nope", "h2", max_attempts=5) is False
    assert store.get_by_username("ayse").password_hash == "h1"


def test_codes_are_not_stored_in_plaintext_by_store_callers(store, tmp_path):
    # The store persists exactly what it is given; the router hands it an
    # HMAC digest. Guard the column name so a refactor cannot start storing
    # a raw "code" column by accident.
    _user(store)
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(account_codes)")}
    finally:
        conn.close()
    assert "code_hash" in cols and "code" not in cols


# --- v2: role requests and administration -------------------------------------

_V1_SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'analyst', 'admin')),
    is_active INTEGER NOT NULL DEFAULT 1,
    email_verified_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE account_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('email_verification', 'password_reset')),
    code_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);
"""


def test_v1_database_is_migrated_without_data_loss(tmp_path):
    path = tmp_path / "accounts.db"
    conn = sqlite3.connect(path)
    conn.executescript(_V1_SCHEMA)
    conn.execute(
        "INSERT INTO users (username, email, password_hash, role, email_verified_at, "
        "created_at, updated_at) VALUES ('eski', 'eski@example.com', 'h-old', "
        "'analyst', 1, 1, 1)"
    )
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    record = AccountStore(path).get_by_username("eski")
    assert record is not None
    assert (record.role, record.password_hash, record.email_verified) == ("analyst", "h-old", True)
    assert record.requested_role is None
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    finally:
        conn.close()


def test_create_user_with_analyst_request_keeps_user_role(store):
    record = store.create_user(
        username="soc1", email="soc1@example.com", password_hash="h",
        requested_role="analyst",
    )
    assert record.role == "user"
    assert record.requested_role == "analyst"


def test_admin_role_can_never_be_requested(store):
    with pytest.raises(ValueError):
        store.create_user(
            username="x1y", email="x@example.com", password_hash="h",
            requested_role="admin",
        )


def test_list_users_and_get_by_id(store):
    a = _user(store)
    b = _user(store, username="mehmet", email="mehmet@example.com")
    assert [u.username for u in store.list_users()] == ["ayse", "mehmet"]
    assert store.get_by_id(b.id).username == "mehmet"
    assert store.get_by_id(9999) is None
    assert a.created_at == 1_800_000_000


def test_set_role_clears_pending_request(store):
    record = store.create_user(
        username="soc1", email="soc1@example.com", password_hash="h",
        requested_role="analyst",
    )
    updated = store.set_role(record.id, "analyst")
    assert (updated.role, updated.requested_role) == ("analyst", None)
    with pytest.raises(ValueError):
        store.set_role(record.id, "root")
    assert store.set_role(9999, "user") is None


def test_clear_role_request(store):
    record = store.create_user(
        username="soc1", email="soc1@example.com", password_hash="h",
        requested_role="analyst",
    )
    updated = store.clear_role_request(record.id)
    assert (updated.role, updated.requested_role) == ("user", None)


def test_set_active(store):
    record = _user(store)
    assert store.set_active(record.id, False).is_active is False
    assert store.set_active(record.id, True).is_active is True
    assert store.set_active(9999, False) is None


# --- v3: users' own provider API keys (ciphertext only) ------------------------

def test_provider_keys_round_trip_and_isolation(store):
    a = _user(store)
    b = _user(store, username="mehmet", email="mehmet@example.com")
    store.save_provider_key(a.id, "virustotal", b"n" * 12, b"cipher-a", last4="ab12")
    store.save_provider_key(b.id, "virustotal", b"m" * 12, b"cipher-b", last4=None)
    rows = store.list_provider_keys(a.id)
    assert [(r.provider, r.ciphertext, r.last4, r.status) for r in rows] == [
        ("virustotal", b"cipher-a", "ab12", "saved_unverified")
    ]
    assert store.list_provider_keys(b.id)[0].ciphertext == b"cipher-b"


def test_saving_again_replaces_and_resets_status(store):
    a = _user(store)
    store.save_provider_key(a.id, "shodan", b"n" * 12, b"c1", last4="1111")
    store.set_provider_key_status(a.id, "shodan", "verified")
    store.save_provider_key(a.id, "shodan", b"o" * 12, b"c2", last4="2222")
    (row,) = store.list_provider_keys(a.id)
    assert (row.ciphertext, row.last4, row.status, row.checked_at) == (b"c2", "2222", "saved_unverified", None)


def test_set_status_and_delete(store, clock):
    a = _user(store)
    store.save_provider_key(a.id, "otx", b"n" * 12, b"c", last4=None)
    assert store.set_provider_key_status(a.id, "otx", "invalid") is True
    (row,) = store.list_provider_keys(a.id)
    assert (row.status, row.checked_at) == ("invalid", int(clock.now))
    assert store.delete_provider_key(a.id, "otx") is True
    assert store.list_provider_keys(a.id) == []
    assert store.delete_provider_key(a.id, "otx") is False


def test_unknown_provider_or_status_is_rejected(store):
    a = _user(store)
    with pytest.raises(ValueError):
        store.save_provider_key(a.id, "evilcorp", b"n" * 12, b"c", last4=None)
    store.save_provider_key(a.id, "otx", b"n" * 12, b"c", last4=None)
    with pytest.raises(ValueError):
        store.set_provider_key_status(a.id, "otx", "totally-fine")


def test_v2_database_gains_provider_keys_without_data_loss(tmp_path):
    path = tmp_path / "accounts.db"
    conn = sqlite3.connect(path)
    conn.executescript(_V1_SCHEMA)
    conn.execute("ALTER TABLE users ADD COLUMN requested_role TEXT")
    conn.execute("ALTER TABLE users ADD COLUMN role_requested_at INTEGER")
    conn.execute(
        "INSERT INTO users (username, email, password_hash, created_at, updated_at) "
        "VALUES ('eski', 'eski@example.com', 'h', 1, 1)"
    )
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()
    store = AccountStore(path)
    user = store.get_by_username("eski")
    assert user is not None and store.list_provider_keys(user.id) == []
    conn = sqlite3.connect(path)
    try:
        # v12: announcement history, AI comment and provider usage.
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 12
        assert conn.execute(
            "SELECT 1 FROM sqlite_master WHERE name = 'username_reservations'"
        ).fetchone()
    finally:
        conn.close()


# --- hardening from the security review ----------------------------------------

def test_brute_force_is_bounded_by_code_issuance(store, clock):
    """Guesses per account per day <= 5 x the codes it can be sent: a fresh
    code every 60 s no longer means a fresh budget without bound."""
    from ioc_enricher.web.api.security.account_store import MAX_CODES_PER_DAY

    user = _user(store)
    issued = 0
    for _ in range(MAX_CODES_PER_DAY + 5):
        clock.now += 61
        issued += store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "good", ttl_seconds=600, cooldown_seconds=60)
    assert issued == MAX_CODES_PER_DAY


def test_wrong_guesses_never_block_a_correct_code(store, clock):
    """No account lockout: an attacker's wrong guesses on earlier codes must
    not stop the owner from using the code they received."""
    user = _user(store)
    for _ in range(6):
        clock.now += 61
        store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "old", ttl_seconds=600)
        for _ in range(5):
            store.reset_password(user.id, "bad", "h2", max_attempts=5)
    clock.now += 61
    store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "good", ttl_seconds=600)
    assert store.reset_password(user.id, "good", "h2", max_attempts=5) is True


def test_verification_spam_does_not_use_up_password_reset(store, clock):
    """Separate daily caps per purpose: one flow cannot starve the other."""
    from ioc_enricher.web.api.security.account_store import MAX_CODES_PER_DAY

    user = _user(store)
    for _ in range(MAX_CODES_PER_DAY):
        clock.now += 61
        store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "v", ttl_seconds=600)
    clock.now += 61
    assert store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "r", ttl_seconds=600) is True


def test_code_issuance_is_capped_per_day(store, clock):
    from ioc_enricher.web.api.security.account_store import MAX_CODES_PER_DAY

    user = _user(store)
    issued = 0
    for _ in range(MAX_CODES_PER_DAY + 3):
        clock.now += 61
        issued += store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "c", ttl_seconds=600, cooldown_seconds=60)
    assert issued == MAX_CODES_PER_DAY
    clock.now += 86_400
    assert store.issue_code(user.id, PURPOSE_PASSWORD_RESET, "c", ttl_seconds=600) is True


def test_unverified_accounts_expire_and_free_their_names(store, clock):
    from ioc_enricher.web.api.security.account_store import UNVERIFIED_ACCOUNT_TTL_SECONDS

    _user(store)                                   # never verified
    clock.now += UNVERIFIED_ACCOUNT_TTL_SECONDS + 1
    # A new registration may now take the e-mail and the username.
    again = store.create_user(username="ayse", email="ayse@example.com", password_hash="h9")
    assert again.password_hash == "h9"


def test_verification_codes_never_outlive_the_unverified_ttl(store, clock):
    """
    A code sent just before the TTL is valid only until the TTL, so a
    never-verified account ends at exactly created_at + TTL — resends cannot
    stretch it (which would also tell it apart from a username reservation).
    """
    from ioc_enricher.web.api.security.account_store import UNVERIFIED_ACCOUNT_TTL_SECONDS

    user = _user(store)
    clock.now += UNVERIFIED_ACCOUNT_TTL_SECONDS - 60
    assert store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "c", ttl_seconds=600)
    clock.now += 61                                # past the TTL: the code ended with it
    store.create_user(username="ayse", email="ayse@example.com", password_hash="h2")
    assert store.get_by_username("ayse").password_hash == "h2"


def test_code_sent_near_the_ttl_still_verifies_before_it(store, clock):
    from ioc_enricher.web.api.security.account_store import UNVERIFIED_ACCOUNT_TTL_SECONDS

    user = _user(store)
    clock.now += UNVERIFIED_ACCOUNT_TTL_SECONDS - 60
    assert store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "c", ttl_seconds=600)
    clock.now += 30
    assert store.verify_email(user.id, "c", max_attempts=5)
    clock.now += UNVERIFIED_ACCOUNT_TTL_SECONDS
    with pytest.raises(EmailTaken):                # verified: kept
        store.create_user(username="other", email="ayse@example.com", password_hash="h")


def test_no_verification_codes_after_the_ttl(store, clock):
    """Resends cannot keep a squatted, never-verified account alive."""
    from ioc_enricher.web.api.security.account_store import UNVERIFIED_ACCOUNT_TTL_SECONDS

    user = _user(store)
    clock.now += UNVERIFIED_ACCOUNT_TTL_SECONDS + 1
    assert store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "c", ttl_seconds=600) is False


def test_verified_accounts_never_expire(store, clock):
    from ioc_enricher.web.api.security.account_store import UNVERIFIED_ACCOUNT_TTL_SECONDS

    user = _user(store)
    store.issue_code(user.id, PURPOSE_EMAIL_VERIFICATION, "c1", ttl_seconds=600)
    assert store.verify_email(user.id, "c1", max_attempts=5)
    clock.now += UNVERIFIED_ACCOUNT_TTL_SECONDS * 10
    with pytest.raises(EmailTaken):
        store.create_user(username="other", email="ayse@example.com", password_hash="h")


def test_guarded_updates_are_atomic(store):
    """The admin guard is part of the UPDATE, not a separate earlier read."""
    target = _user(store, username="target1", email="t@example.com")
    store.set_role(target.id, "admin")            # promoted concurrently
    assert store.set_role(target.id, "user", target_roles=("user", "analyst")) is None
    assert store.set_active(target.id, False, target_roles=("user", "analyst")) is None
    assert store.get_by_id(target.id).role == "admin"
    assert store.get_by_id(target.id).is_active is True
    # Self-protection and pending-request checks are atomic too.
    assert store.set_role(target.id, "user", not_username="target1") is None
    assert store.clear_role_request(target.id, require_pending=True) is None


# --- username reservation (no e-mail oracle through the username) -------------

def test_email_taken_still_reserves_the_username(store):
    """
    A registration that fails on a taken e-mail holds its username exactly
    like one that succeeded, so retrying that username cannot tell whether
    the e-mail was already registered.
    """
    _user(store)
    with pytest.raises(EmailTaken):
        store.create_user(username="probe", email="ayse@example.com", password_hash="h")
    with pytest.raises(UsernameTaken):
        store.create_user(username="PROBE", email="fresh@example.com", password_hash="h")


def test_username_reservation_ends_with_the_unverified_ttl(store, clock):
    from ioc_enricher.web.api.security.account_store import UNVERIFIED_ACCOUNT_TTL_SECONDS

    _user(store)
    with pytest.raises(EmailTaken):
        store.create_user(username="probe", email="ayse@example.com", password_hash="h")
    clock.now += UNVERIFIED_ACCOUNT_TTL_SECONDS - 1
    with pytest.raises(UsernameTaken):
        store.create_user(username="probe", email="fresh@example.com", password_hash="h")
    clock.now += 2
    store.create_user(username="probe", email="fresh@example.com", password_hash="h")


def test_reserved_username_is_not_an_account(store):
    _user(store)
    with pytest.raises(EmailTaken):
        store.create_user(username="probe", email="ayse@example.com", password_hash="h")
    assert store.get_by_username("probe") is None
    assert [u.username for u in store.list_users()] == ["ayse"]


def test_v10_removes_greynoise_keys_and_nothing_else(tmp_path, monkeypatch):
    from ioc_enricher.web.api.security import account_store as store_module

    path = tmp_path / "accounts.db"
    with monkeypatch.context() as old:  # a file exactly as the v9 release left it
        old.setattr(store_module, "SCHEMA_VERSION", 9)
        AccountStore(path)._connect(create=True).close()
    conn = sqlite3.connect(path)
    conn.executescript("""
        INSERT INTO users (id, username, email, password_hash, role, created_at, updated_at)
            VALUES (1, 'ada', 'ada@example.com', 'h1', 'admin', 1, 2),
                   (2, 'bob', 'bob@example.com', 'h2', 'user', 3, 4);
        INSERT INTO admin_audit (at, actor, actor_account_id, target_id, action, detail, target_username)
            VALUES (10, 'bob', 2, 2, 'provider-key-duplicate', 'greynoise', 'bob');
        INSERT INTO provider_keys (user_id, provider, nonce, ciphertext, last4, status,
                                   checked_at, updated_at, fingerprint)
            VALUES (1, 'greynoise', x'01', x'02', 'aaaa', 'verified', 5, 6, 'f1'),
                   (1, 'virustotal', x'03', x'04', 'bbbb', 'verified', 7, 8, 'f2'),
                   (2, 'greynoise', x'05', x'06', NULL, 'invalid', NULL, 9, NULL),
                   (2, 'otx', x'07', x'08', NULL, 'saved_unverified', NULL, 10, NULL);
    """)

    def dump(table, where="1"):
        return conn.execute(f"SELECT * FROM {table} WHERE {where} ORDER BY 1, 2").fetchall()

    others = "provider != 'greynoise'"
    before = dump("users"), dump("admin_audit"), dump("provider_keys", others)
    conn.close()

    store = AccountStore(path)
    assert [k.provider for k in store.list_provider_keys(1)] == ["virustotal"]
    assert [k.provider for k in store.list_provider_keys(2)] == ["otx"]
    conn = sqlite3.connect(path)
    try:
        assert (dump("users"), dump("admin_audit"), dump("provider_keys")) == before
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        with pytest.raises(sqlite3.IntegrityError):  # the new CHECK list
            conn.execute("INSERT INTO provider_keys (user_id, provider, nonce, ciphertext, updated_at) "
                         "VALUES (1, 'greynoise', x'01', x'02', 1)")
    finally:
        conn.close()

    # The new provider, the one-account-per-key rule and the cascade all work.
    store.save_provider_key(1, "crowdsec", b"n", b"c", last4=None, fingerprint="f9")
    with pytest.raises(store_module.ProviderKeyInUse):
        store.save_provider_key(2, "crowdsec", b"n", b"c", last4=None, fingerprint="f9")
    with pytest.raises(store_module.ProviderKeyInUse):
        store.save_provider_key(2, "virustotal", b"n", b"c", last4=None, fingerprint="f2")
    store.delete_user(2)
    assert store.list_provider_keys(2) == []
