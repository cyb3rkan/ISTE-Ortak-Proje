"""
Persistent user accounts (SQLite, standard library only).

Registered users and their one-time codes (e-mail verification, password
reset) live in a single SQLite file. The env-configured bootstrap admin is
*not* stored here — it keeps working exactly as before, see
:mod:`.user_auth`.

Schema and migrations
---------------------
The schema version is ``PRAGMA user_version``. Opening the store applies any
pending migration from :data:`_MIGRATIONS` inside one ``BEGIN IMMEDIATE``
transaction; migrations only add, except v10, which removed the keys of a
dropped provider, and v12, which moved the announcement to its history. A
file whose version is *newer* than this code knows is refused (fail closed)
rather than downgraded.

Read paths never create the database file: until the first registration
there are simply no stored accounts. That keeps a deployment that does not
use registration free of side effects.

Codes
-----
The store persists only what callers hand it as ``code_hash`` (an HMAC
digest, see the accounts router) — never a plaintext code. A code is single
use, expires, is bound to one purpose, is burnt after ``max_attempts`` wrong
guesses and is superseded by the next code issued for the same purpose.

Role requests
-------------
A registration may *request* the SOC role (``requested_role = 'analyst'``).
A request grants nothing: the account keeps the ``user`` role until an
administrator approves it. The ``admin`` role can never be requested.

Provider keys
-------------
Users' own provider API keys are stored as AES-GCM ciphertext only (see
:mod:`.provider_key_vault`); this module never sees a plaintext key.

Nothing here logs an e-mail address, password hash, code or key.
"""
from __future__ import annotations

import dataclasses
import hmac
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal, Optional, Sequence, Union

from ....utils.fileio import private_dir

log = logging.getLogger("ioc_enricher.web.auth")

PURPOSE_EMAIL_VERIFICATION = "email_verification"
PURPOSE_PASSWORD_RESET = "password_reset"

#: Roles a stored account may hold. Public registration always uses "user".
STORED_ROLES = ("user", "analyst", "admin")
DEFAULT_ROLE = "user"
#: Roles a public registration may ask an administrator for.
REQUESTABLE_ROLES = ("analyst",)

#: Codes of one purpose (verification, or reset) an account may be sent in
#: 24 h. This bounds brute force — at most 5 guesses per code, so 5 x this
#: per purpose per day — without a lockout: wrong guesses never block the
#: code the owner received, and the two purposes have separate allowances
#: so spamming one flow cannot starve the other.
MAX_CODES_PER_DAY = 10
#: A never-verified account is removed after this long, freeing its
#: username and e-mail (prevents squatting someone else's address). Its
#: verification codes never outlive it, so it ends at exactly this age. A
#: registration refused for a taken e-mail holds its username just as long
#: (a reservation), so retrying the username cannot reveal the e-mail.
UNVERIFIED_ACCOUNT_TTL_SECONDS = 86_400
_DAY_SECONDS = 86_400

#: Daily counts older than this are deleted (two whole calendar months fit).
USAGE_RETENTION_DAYS = 62
_DAILY_TABLES = ("ai_usage", "ai_usage_total", "provider_usage_daily")

#: Providers a user may store an API key for (``RiskDTO.breakdown`` ids).
PROVIDER_IDS = ("virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce")
#: States of a stored key. Only a real provider check produces "verified".
PROVIDER_KEY_STATUSES = (
    "saved_unverified", "verified", "invalid", "permission_denied",
    "rate_limited", "provider_unreachable", "unexpected_error",
)

_MIGRATIONS = (
    # v1: accounts and their one-time codes.
    """
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user'
            CHECK (role IN ('user', 'analyst', 'admin')),
        is_active INTEGER NOT NULL DEFAULT 1,
        email_verified_at INTEGER,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE TABLE account_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        purpose TEXT NOT NULL
            CHECK (purpose IN ('email_verification', 'password_reset')),
        code_hash TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
    );
    CREATE INDEX idx_account_codes_active
        ON account_codes (user_id, purpose, consumed_at);
    """,
    # v2: a pending role request (SOC membership awaiting admin approval).
    """
    ALTER TABLE users ADD COLUMN requested_role TEXT
        CHECK (requested_role IS NULL OR requested_role IN ('analyst'));
    ALTER TABLE users ADD COLUMN role_requested_at INTEGER;
    """,
    # v3: users' own provider API keys, encrypted (ciphertext + nonce only).
    """
    CREATE TABLE provider_keys (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        provider TEXT NOT NULL CHECK (provider IN
            ('virustotal', 'abuseipdb', 'shodan', 'otx', 'greynoise', 'zerobounce')),
        nonce BLOB NOT NULL,
        ciphertext BLOB NOT NULL,
        last4 TEXT,
        status TEXT NOT NULL DEFAULT 'saved_unverified',
        checked_at INTEGER,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, provider)
    );
    """,
    # v4: usernames held by registrations refused for a taken e-mail.
    """
    CREATE TABLE username_reservations (
        username TEXT PRIMARY KEY COLLATE NOCASE,
        expires_at INTEGER NOT NULL
    );
    """,
    # v5: self-service — "sign out everywhere" (tokens carry a credential
    # fingerprint that includes this) and an e-mail change awaiting its code.
    """
    ALTER TABLE users ADD COLUMN sessions_valid_after INTEGER;
    ALTER TABLE users ADD COLUMN pending_email TEXT;
    """,
    # v6: administrator security — a persistent audit log of admin changes
    # (no foreign keys: a record outlives the accounts it names), TOTP
    # credentials (secret encrypted: nonce + ciphertext only) with one-time
    # recovery codes (HMAC digests only), and failed second-factor attempts.
    """
    CREATE TABLE admin_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        actor_account_id INTEGER,
        target_id INTEGER,
        action TEXT NOT NULL,
        detail TEXT
    );
    CREATE TABLE mfa_credentials (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        nonce BLOB NOT NULL,
        ciphertext BLOB NOT NULL,
        created_at INTEGER NOT NULL,
        enabled_at INTEGER,
        last_step INTEGER
    );
    CREATE TABLE mfa_recovery_codes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL,
        used_at INTEGER
    );
    CREATE INDEX idx_mfa_recovery_user ON mfa_recovery_codes (user_id);
    CREATE TABLE mfa_failures (
        subject TEXT NOT NULL,
        at INTEGER NOT NULL
    );
    CREATE INDEX idx_mfa_failures ON mfa_failures (subject, at);
    """,
    # v7: when an account was last sent an unsolicited notice of a kind
    # (e.g. "someone tried to register with your address"), so one cannot be
    # used to flood the address.
    """
    CREATE TABLE account_notices (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        sent_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, kind)
    );
    """,
    # v8: one account per provider key — a keyed one-way fingerprint of each
    # stored key (see provider_key_vault), unique per provider.
    """
    ALTER TABLE provider_keys ADD COLUMN fingerprint TEXT;
    CREATE UNIQUE INDEX idx_provider_keys_fingerprint
        ON provider_keys (provider, fingerprint) WHERE fingerprint IS NOT NULL;
    """,
    # v9: admin panel — the target's name as it was at the time of an audited
    # event (NULL in older rows: read from the account while it exists), and
    # when an account last completed a sign-in.
    """
    ALTER TABLE admin_audit ADD COLUMN target_username TEXT;
    ALTER TABLE users ADD COLUMN last_login_at INTEGER;
    """,
    # v10: CrowdSec replaces GreyNoise. SQLite cannot change a CHECK in place,
    # so the table is rebuilt; stored GreyNoise keys are deleted, every other
    # key is copied unchanged.
    """
    CREATE TABLE provider_keys_v10 (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        provider TEXT NOT NULL CHECK (provider IN
            ('virustotal', 'abuseipdb', 'shodan', 'otx', 'crowdsec', 'zerobounce')),
        nonce BLOB NOT NULL,
        ciphertext BLOB NOT NULL,
        last4 TEXT,
        status TEXT NOT NULL DEFAULT 'saved_unverified',
        checked_at INTEGER,
        updated_at INTEGER NOT NULL,
        fingerprint TEXT,
        PRIMARY KEY (user_id, provider)
    );
    INSERT INTO provider_keys_v10
        (user_id, provider, nonce, ciphertext, last4, status, checked_at, updated_at, fingerprint)
        SELECT user_id, provider, nonce, ciphertext, last4, status, checked_at, updated_at,
               fingerprint
        FROM provider_keys WHERE provider != 'greynoise';
    DROP TABLE provider_keys;
    ALTER TABLE provider_keys_v10 RENAME TO provider_keys;
    CREATE UNIQUE INDEX idx_provider_keys_fingerprint
        ON provider_keys (provider, fingerprint) WHERE fingerprint IS NOT NULL;
    """,
    # v11: administrator settings (no row = the default) and the one active
    # announcement. New tables only; nothing existing is touched.
    """
    CREATE TABLE app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE TABLE announcement (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        message TEXT NOT NULL CHECK (length(message) BETWEEN 1 AND 300),
        level TEXT NOT NULL CHECK (level IN ('info', 'warning')),
        expires_at INTEGER,
        updated_at INTEGER NOT NULL
    );
    """,
    # v12: announcement history (the one announcement of v11 moves there; at
    # most one row is current) with a read mark per account; AI comment counts
    # per account and for the server, and the comments being written; requests
    # sent with an account's own provider keys, and what a provider last said
    # about a key's quota. Days are UTC dates (YYYY-MM-DD). Rows of an account
    # go with it; the server total names nobody and stays.
    """
    CREATE TABLE announcements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        message TEXT NOT NULL CHECK (length(message) BETWEEN 1 AND 300),
        level TEXT NOT NULL CHECK (level IN ('info', 'warning')),
        published_at INTEGER NOT NULL,
        expires_at INTEGER,
        is_current INTEGER UNIQUE CHECK (is_current = 1),
        ended_at INTEGER,
        end_reason TEXT CHECK (end_reason IN ('removed', 'replaced'))
    );
    INSERT INTO announcements (message, level, published_at, expires_at, is_current)
        SELECT message, level, updated_at, expires_at, 1 FROM announcement;
    DROP TABLE announcement;
    CREATE TABLE announcement_reads (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        last_read_id INTEGER NOT NULL,
        read_at INTEGER NOT NULL
    );
    CREATE TABLE ai_usage (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        day TEXT NOT NULL,
        comments INTEGER NOT NULL DEFAULT 0 CHECK (comments >= 0),
        PRIMARY KEY (user_id, day)
    );
    CREATE TABLE ai_usage_total (
        day TEXT PRIMARY KEY,
        comments INTEGER NOT NULL DEFAULT 0 CHECK (comments >= 0),
        prompt_tokens INTEGER NOT NULL DEFAULT 0,
        completion_tokens INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE ai_comment_requests (
        report_id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        day TEXT NOT NULL,
        started_at INTEGER NOT NULL
    );
    CREATE TABLE provider_usage_daily (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        provider TEXT NOT NULL,
        day TEXT NOT NULL,
        requests INTEGER NOT NULL DEFAULT 0 CHECK (requests >= 0),
        PRIMARY KEY (user_id, provider, day)
    );
    CREATE TABLE provider_quota (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        provider TEXT NOT NULL,
        quota_limit INTEGER,
        used INTEGER,
        remaining INTEGER,
        resets_at INTEGER,
        measured_at INTEGER,
        attempted_at INTEGER,
        PRIMARY KEY (user_id, provider)
    );
    """,
)

#: The schema version this code writes and understands.
SCHEMA_VERSION = len(_MIGRATIONS)


def utc_day(at: float) -> str:
    """The UTC date of an epoch time, as the daily counts store it."""
    return time.strftime("%Y-%m-%d", time.gmtime(at))


def next_utc_midnight(at: float) -> int:
    """When the UTC day of *at* ends (epoch seconds)."""
    return (int(at) // _DAY_SECONDS + 1) * _DAY_SECONDS


def _statements(script: str) -> list[str]:
    """Split a migration script into complete SQL statements. A ';' inside a
    string literal or a trigger body does not end a statement (sqlite3 decides
    completeness, not a plain split)."""
    statements, buffer = [], ""
    for part in script.split(";"):
        buffer += part + ";"
        if sqlite3.complete_statement(buffer):
            if buffer.strip().strip(";").strip():
                statements.append(buffer.strip())
            buffer = ""
    if buffer.strip().strip(";").strip():
        raise ValueError("migration script ends with an incomplete statement")
    return statements


class AccountStoreUnavailable(RuntimeError):
    """The account database cannot be used (I/O error, unknown schema)."""


class UsernameTaken(Exception):
    """The username is already registered (case-insensitively)."""


class ProviderKeyInUse(Exception):
    """The provider key is already stored by another account."""


@dataclass(frozen=True)
class UnfingerprintedKey:
    """A key stored before fingerprints existed (ciphertext only)."""

    user_id: int
    provider: str
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)


class EmailTaken(Exception):
    """The e-mail address is already registered (case-insensitively)."""


@dataclass(frozen=True)
class AccountRecord:
    """A stored account. ``password_hash`` is never part of ``repr()``."""

    id: int
    username: str
    email: str
    role: str
    is_active: bool
    email_verified: bool
    password_hash: str = field(repr=False)
    requested_role: Optional[str] = None
    created_at: int = 0
    # Self-service (v5): set by "sign out everywhere"; part of the token
    # credential fingerprint, so bumping it ends every session.
    sessions_valid_after: Optional[int] = None
    # An e-mail change waiting for the code sent to the new address.
    pending_email: Optional[str] = field(default=None, repr=False)
    # Admin security (v6): a TOTP second factor is enabled for this account.
    mfa_enabled: bool = False
    # Last completed sign-in (v9), second factor included; None if never.
    last_login_at: Optional[int] = None


@dataclass(frozen=True)
class ProviderKeyRecord:
    """A stored provider key: ciphertext and display metadata only."""

    provider: str
    status: str
    last4: Optional[str]
    updated_at: int
    checked_at: Optional[int]
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)


#: Longest audit ``detail`` kept (a short summary such as "user->analyst").
AUDIT_DETAIL_MAX = 200

#: Every ``action`` the audit log records (also the values its filter takes).
AuditAction = Literal[
    "role", "role-request", "role-request-submitted",
    "status", "delete", "account-self-delete",
    "mfa-enable", "mfa-disable", "mfa-throttled",
    "provider-key-duplicate",
    "sessions-revoke", "password-reset-email", "mfa-reset",
    "registration", "announcement-set", "announcement-clear", "announcement-delete",
    "cache-clear", "audit-export", "ai-settings",
]

#: What a stored administrator ("manager") may see of the audit log: changes
#: to user / analyst accounts, what those accounts did themselves, and the
#: announcement. An action in none of these lists stays hidden from managers.
_AUDIT_ON_ACCOUNT = (
    "role", "role-request", "status", "delete",
    "sessions-revoke", "password-reset-email", "mfa-reset",
)
_AUDIT_BY_ACCOUNT = (
    "role-request-submitted", "account-self-delete",
    "mfa-enable", "mfa-disable", "mfa-throttled", "provider-key-duplicate",
)
_AUDIT_ANNOUNCEMENT = ("announcement-set", "announcement-clear", "announcement-delete")

#: Rows of one audit export at most (the newest ones).
AUDIT_EXPORT_MAX = 10_000

_REGISTRATION_KEY = "registration"


@dataclass(frozen=True)
class AuditEntry:
    """An admin change to record. Never an e-mail, password, code or secret."""

    actor: str
    actor_account_id: Optional[int]  # None for the env bootstrap admin
    action: str
    detail: Optional[str] = None


@dataclass(frozen=True)
class AuditRecord:
    """A stored audit row."""

    id: int
    at: int
    actor: str
    actor_account_id: Optional[int]
    target_id: Optional[int]
    action: str
    detail: Optional[str]
    # The name recorded with the event, else the account's (older rows).
    target_username: Optional[str] = None
    target_exists: bool = False


@dataclass(frozen=True)
class MfaRecord:
    """An account's TOTP credential: the secret is ciphertext only."""

    created_at: int
    enabled_at: Optional[int]
    last_step: Optional[int]
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)

    @property
    def enabled(self) -> bool:
        return self.enabled_at is not None


@dataclass(frozen=True)
class Announcement:
    """The one active announcement (plain text)."""

    message: str
    level: str
    expires_at: Optional[int]
    updated_at: int


#: Announcements a history request returns, and the unread count looks at.
ANNOUNCEMENT_HISTORY_MAX = 50

AnnouncementStatus = Literal["active", "expired", "removed", "replaced"]


@dataclass(frozen=True)
class PastAnnouncement:
    """An announcement in the history, the active one included."""

    id: int
    message: str
    level: str
    published_at: int
    expires_at: Optional[int]
    ended_at: Optional[int]
    status: AnnouncementStatus
    # None: the reader has no stored account, so nothing is remembered.
    read: Optional[bool]


@dataclass(frozen=True)
class StoreStats:
    """Facts about the database, without its location or any account data."""

    schema_version: Optional[int]
    size_bytes: int
    accounts_by_role: dict[str, int]


class RegistrationClosed(Exception):
    """An administrator has closed public registration."""


class CodeThrottled(Exception):
    """No new code now: one was just sent, or the daily allowance is used."""


#: The acting stored admin is still an active admin (checked in the write).
_ACTOR_IS_ADMIN = (
    "EXISTS (SELECT 1 FROM users actor WHERE actor.id = ? "
    "AND actor.role = 'admin' AND actor.is_active = 1)"
)
#: The owner of a ``provider_keys`` row may use keys (administrators may not).
_OWNER_NOT_ADMIN = (
    "EXISTS (SELECT 1 FROM users o WHERE o.id = provider_keys.user_id AND o.role != 'admin')"
)
#: Moves the timestamp every token's credential fingerprint includes.
_REVOKE_SESSIONS = "sessions_valid_after = MAX(?, COALESCE(sessions_valid_after, 0) + 1)"


def _in(values: Sequence[str]) -> str:
    """``('a', 'b')`` from this module's own constants (never from input)."""
    return "(" + ", ".join(f"'{v}'" for v in values) + ")"


#: Ids whose account is, or was when it was deleted, an administrator.
_ADMIN_IDS = (
    "SELECT id FROM users WHERE role = 'admin' UNION ALL "
    "SELECT target_id FROM admin_audit WHERE action = 'delete' AND target_id IS NOT NULL "
    "AND (detail LIKE '% role=admin' OR detail LIKE '% role=admin %')"
)
#: Ids whose account is, or was when it was deleted, a user or an analyst.
_MEMBER_IDS = (
    "SELECT id FROM users WHERE role != 'admin' UNION ALL "
    "SELECT target_id FROM admin_audit WHERE target_id IS NOT NULL "
    "AND (action = 'account-self-delete' OR (action = 'delete' "
    "AND (detail LIKE '% role=user' OR detail LIKE '% role=user %' "
    "OR detail LIKE '% role=analyst' OR detail LIKE '% role=analyst %')))"
)
#: Audit id ranges in which an account was an administrator, read from its
#: recorded role changes (both changes included).
_ADMIN_SPANS = (
    "WITH changes AS (SELECT target_id, id, detail, "
    "LAG(id, 1, 0) OVER w AS before, LEAD(id, 1, 9223372036854775807) OVER w AS after "
    "FROM admin_audit WHERE action = 'role' AND target_id IS NOT NULL "
    "WINDOW w AS (PARTITION BY target_id ORDER BY id)) "
    "SELECT target_id, id AS first, after - 1 AS last FROM changes WHERE detail LIKE '%->admin' "
    "UNION ALL "
    "SELECT target_id, before + 1, id FROM changes WHERE detail LIKE 'admin->%'"
)


def _never_admin(column: str) -> str:
    """The account in *column* is no administrator, nor was one at the row."""
    return (
        f"{column} NOT IN ({_ADMIN_IDS}) AND NOT EXISTS (SELECT 1 FROM ({_ADMIN_SPANS}) s "
        f"WHERE s.target_id = {column} AND a.id BETWEEN s.first AND s.last)"
    )


#: The rows of ``admin_audit a`` a manager may see. What cannot be told apart
#: from an administrator's row stays hidden. A change made *by* a stored
#: administrator needs no proof of the target's role once the account is gone:
#: managers could never change administrators. Something an account did itself
#: is judged by who did it (the env administrator has no account id).
_MANAGER_AUDIT = (
    f"(a.action IN {_in(_AUDIT_ANNOUNCEMENT)}"
    f" OR (a.action IN {_in(_AUDIT_ON_ACCOUNT)} AND a.target_id IS NOT NULL"
    f" AND (a.actor_account_id IS NOT NULL OR a.target_id IN ({_MEMBER_IDS}))"
    f" AND {_never_admin('a.target_id')})"
    f" OR (a.action IN {_in(_AUDIT_BY_ACCOUNT)} AND a.actor_account_id IS NOT NULL"
    f" AND COALESCE(a.target_id, a.actor_account_id) = a.actor_account_id"
    f" AND a.actor_account_id IN ({_MEMBER_IDS})"
    f" AND {_never_admin('a.actor_account_id')}))"
)


def _guarded_where(
    user_id: int,
    *,
    target_roles: Optional[Sequence[str]] = None,
    not_username: Optional[str] = None,
    require_pending: bool = False,
    actor_id: Optional[int] = None,
) -> tuple[str, list]:
    """The ``WHERE`` clause (fixed SQL, bound values) of a guarded change."""
    where, params = "id = ?", [user_id]
    if target_roles is not None:
        where += f" AND role IN ({', '.join('?' * len(target_roles))})"
        params.extend(target_roles)
    if not_username is not None:
        where += " AND username != ?"
        params.append(not_username)
    if require_pending:
        where += " AND requested_role IS NOT NULL"
    if actor_id is not None:
        where += f" AND {_ACTOR_IS_ADMIN}"
        params.append(actor_id)
    return where, params


_USER_COLUMNS = (
    "id, username, email, role, is_active, email_verified_at, password_hash, "
    "requested_role, created_at, sessions_valid_after, pending_email, "
    "EXISTS (SELECT 1 FROM mfa_credentials m WHERE m.user_id = users.id "
    "AND m.enabled_at IS NOT NULL), last_login_at"
)


def _record(row: Optional[tuple]) -> Optional[AccountRecord]:
    if row is None:
        return None
    return AccountRecord(
        id=row[0],
        username=row[1],
        email=row[2],
        role=row[3],
        is_active=bool(row[4]),
        email_verified=row[5] is not None,
        password_hash=row[6],
        requested_role=row[7],
        created_at=row[8],
        sessions_valid_after=row[9],
        pending_email=row[10],
        mfa_enabled=bool(row[11]),
        last_login_at=row[12],
    )


class AccountStore:
    """
    Thread-safe facade over the SQLite account database.

    Every operation opens its own short-lived connection, so the store is
    safe to share across FastAPI's worker threads.
    """

    def __init__(
        self,
        path: Union[str, Path],
        *,
        clock: Callable[[], float] = time.time,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._path = Path(path)
        self._clock = clock
        self._timeout = timeout_seconds
        self._migrated = False
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Connection / migrations
    # ------------------------------------------------------------------

    def _now(self) -> int:
        return int(self._clock())

    def _connect(self, *, create: bool) -> Optional[sqlite3.Connection]:
        """Open a migrated connection, or ``None`` if the file is absent and
        *create* is false."""
        try:
            if not self._path.exists():
                if not create:
                    return None
                private_dir(self._path.parent)
            conn = sqlite3.connect(
                self._path, timeout=self._timeout, isolation_level=None
            )
        except (OSError, sqlite3.Error) as exc:
            log.error("account-store-unavailable: cannot open the database")
            raise AccountStoreUnavailable("account database unavailable") from exc
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            if not self._migrated:
                with self._lock:
                    self._migrate(conn)
                    self._migrated = True
        except BaseException:
            conn.close()
            raise
        return conn

    def _migrate(self, conn: sqlite3.Connection) -> None:
        try:
            conn.execute("BEGIN IMMEDIATE")
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                conn.execute("ROLLBACK")
                log.error(
                    "account-store-unavailable: database schema v%s is newer "
                    "than this release understands (v%s); refusing to use it.",
                    version, SCHEMA_VERSION,
                )
                raise AccountStoreUnavailable("account database schema is newer")
            for number in range(version, SCHEMA_VERSION):
                for statement in _statements(_MIGRATIONS[number]):
                    conn.execute(statement)
                log.info("account-store: applied schema migration v%s", number + 1)
            # PRAGMA does not take parameters; SCHEMA_VERSION is a constant.
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            log.error("account-store-unavailable: migration failed")
            raise AccountStoreUnavailable("account database migration failed") from exc

    def _run(self, fn, *, create: bool = False, default=None):
        """Run ``fn(conn)`` in a transaction; map SQLite errors to
        :class:`AccountStoreUnavailable`."""
        conn = self._connect(create=create)
        if conn is None:
            return default
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = fn(conn)
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
            return result
        except sqlite3.IntegrityError:
            raise
        except sqlite3.Error as exc:
            log.error("account-store-unavailable: query failed")
            raise AccountStoreUnavailable("account database unavailable") from exc
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    def create_user(
        self,
        *,
        username: str,
        email: str,
        password_hash: str,
        role: str = DEFAULT_ROLE,
        requested_role: Optional[str] = None,
        require_open: bool = False,
    ) -> AccountRecord:
        """Create an account. *require_open* (public registration) raises
        :class:`RegistrationClosed`, checked in the same transaction."""
        if role not in STORED_ROLES:
            raise ValueError("unsupported role")
        if requested_role is not None and requested_role not in REQUESTABLE_ROLES:
            raise ValueError("role cannot be requested")

        def op(conn: sqlite3.Connection) -> Optional[AccountRecord]:
            if require_open and not self._registration_open(conn):
                raise RegistrationClosed()
            # Never-verified accounts past their TTL (counted from creation,
            # fixed) give their names back once no code they were sent is
            # still usable. No verification code is issued after the TTL, nor
            # valid beyond it (issue_code), so resends cannot keep a squatted
            # account alive. Expired username reservations go the same way.
            now = self._now()
            self._purge(conn, now)
            if conn.execute(
                "SELECT 1 FROM users WHERE username = ? UNION ALL "
                "SELECT 1 FROM username_reservations WHERE username = ?",
                (username, username),
            ).fetchone():
                raise UsernameTaken()
            if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
                # Hold the username as a new account would hold it, then
                # report the e-mail (committed, so not raised in here).
                self._reserve_username(conn, username, now)
                return None
            cur = conn.execute(
                "INSERT INTO users (username, email, password_hash, role, "
                "requested_role, role_requested_at, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    username, email, password_hash, role, requested_role,
                    now if requested_role else None, now, now,
                ),
            )
            row = conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE id = ?", (cur.lastrowid,)  # nosec B608  # fixed column list _USER_COLUMNS
            ).fetchone()
            return _record(row)

        try:
            record = self._run(op, create=True)
        except sqlite3.IntegrityError as exc:
            # Lost a race against a concurrent registration.
            message = str(exc).lower()
            if "email" in message:
                self._run(lambda conn: self._reserve_username(conn, username, self._now()))
                raise EmailTaken() from exc
            raise UsernameTaken() from exc
        if record is None:
            raise EmailTaken()
        return record

    @staticmethod
    def _purge(conn: sqlite3.Connection, now: int) -> int:
        """Delete never-verified accounts past their TTL and expired username
        reservations; returns the number of accounts removed."""
        removed = conn.execute(
            "DELETE FROM users WHERE email_verified_at IS NULL AND created_at < ? "
            "AND NOT EXISTS (SELECT 1 FROM account_codes c WHERE c.user_id = users.id "
            "AND c.consumed_at IS NULL AND c.expires_at > ?)",
            (now - UNVERIFIED_ACCOUNT_TTL_SECONDS, now),
        ).rowcount
        conn.execute("DELETE FROM username_reservations WHERE expires_at < ?", (now,))
        return removed

    def purge_expired(self) -> int:
        """Scheduled cleanup (see app._account_cleanup_loop): expired accounts
        and old daily counts. No database file yet: nothing to do, and nothing
        is created."""

        def op(conn: sqlite3.Connection) -> int:
            now = self._now()
            oldest = utc_day(max(0, now - USAGE_RETENTION_DAYS * _DAY_SECONDS))
            for table in _DAILY_TABLES:
                conn.execute(f"DELETE FROM {table} WHERE day < ?", (oldest,))  # nosec B608  # fixed names in _DAILY_TABLES
            return self._purge(conn, now)

        return int(self._run(op, default=0))

    @staticmethod
    def _reserve_username(conn: sqlite3.Connection, username: str, now: int) -> None:
        """Hold *username* for as long as a never-verified account would."""
        conn.execute(
            "INSERT OR IGNORE INTO username_reservations (username, expires_at) "
            "VALUES (?, ?)",
            (username, now + UNVERIFIED_ACCOUNT_TTL_SECONDS),
        )

    def get_by_username(self, username: str) -> Optional[AccountRecord]:
        return self._run(
            lambda conn: _record(conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE username = ?", (username,)  # nosec B608  # fixed column list _USER_COLUMNS
            ).fetchone())
        )

    def get_by_email(self, email: str) -> Optional[AccountRecord]:
        return self._run(
            lambda conn: _record(conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE email = ?", (email,)  # nosec B608  # fixed column list _USER_COLUMNS
            ).fetchone())
        )

    def get_by_id(self, user_id: int) -> Optional[AccountRecord]:
        return self._run(lambda conn: self._fetch(conn, user_id))

    def list_users(self) -> list[AccountRecord]:
        return self._run(
            lambda conn: [
                _record(row) for row in conn.execute(
                    f"SELECT {_USER_COLUMNS} FROM users ORDER BY id"  # nosec B608  # fixed column list _USER_COLUMNS
                ).fetchall()
            ],
            default=[],
        )

    @staticmethod
    def _fetch(conn: sqlite3.Connection, user_id: int) -> Optional[AccountRecord]:
        return _record(conn.execute(
            f"SELECT {_USER_COLUMNS} FROM users WHERE id = ?", (user_id,)  # nosec B608  # fixed column list _USER_COLUMNS
        ).fetchone())

    def _update(
        self,
        user_id: int,
        assignments: str,
        params: tuple,
        *,
        target_roles: Optional[Sequence[str]] = None,
        not_username: Optional[str] = None,
        require_pending: bool = False,
        actor_id: Optional[int] = None,
        audit: Optional["AuditEntry"] = None,
    ) -> Optional[AccountRecord]:
        """
        Apply a fixed ``SET`` clause (never caller-built SQL) to one user.

        The guards are part of the same ``UPDATE`` statement, so a check
        cannot be raced by a concurrent change (no read-then-write gap):
        ``target_roles`` needs the account to hold one of these roles,
        ``not_username`` skips the acting account,
        ``require_pending`` needs an open role request,
        ``actor_id`` needs that account to be an active admin still.
        *audit* is recorded in the same transaction, only if a row changed.
        Returns ``None`` when no row matched (missing or guarded).
        """
        where, guard_params = _guarded_where(
            user_id, target_roles=target_roles, not_username=not_username,
            require_pending=require_pending, actor_id=actor_id,
        )

        def op(conn: sqlite3.Connection) -> Optional[AccountRecord]:
            cur = conn.execute(
                f"UPDATE users SET {assignments}, updated_at = ? WHERE {where}",  # nosec B608  # SET text is written in this class; WHERE from _guarded_where
                (*params, self._now(), *guard_params),
            )
            if not cur.rowcount:
                return None
            if audit is not None:
                self._write_audit(conn, audit, user_id, self._now())
            return self._fetch(conn, user_id)

        return self._run(op)

    # ------------------------------------------------------------------
    # Administration (callers enforce who may do this)
    # ------------------------------------------------------------------

    def set_role(self, user_id: int, role: str, **guards) -> Optional[AccountRecord]:
        """Assign *role*; any pending role request is settled by it."""
        if role not in STORED_ROLES:
            raise ValueError("unsupported role")
        return self._update(
            user_id, "role = ?, requested_role = NULL, role_requested_at = NULL", (role,),
            **guards,
        )

    def approve_role_request(self, user_id: int, **guards) -> Optional[AccountRecord]:
        """Grant the pending requested role (atomically: the request must
        still be open when the row is written)."""
        return self._update(
            user_id,
            "role = requested_role, requested_role = NULL, role_requested_at = NULL",
            (), require_pending=True, **guards,
        )

    def request_role(
        self, user_id: int, role: str, *, audit: Optional["AuditEntry"] = None
    ) -> Optional[AccountRecord]:
        """
        Self-service: an active everyday ``user`` asks for *role* (grants
        nothing; an administrator decides). Atomic: written only while the
        account is still an active ``user`` with no open request, so a
        concurrent decision or a second click cannot be overwritten. Returns
        the updated record, or ``None`` when those conditions did not hold.
        """
        if role not in REQUESTABLE_ROLES:
            raise ValueError("unsupported role")

        def op(conn: sqlite3.Connection) -> Optional[AccountRecord]:
            now = self._now()
            cur = conn.execute(
                "UPDATE users SET requested_role = ?, role_requested_at = ?, updated_at = ? "
                "WHERE id = ? AND role = 'user' AND requested_role IS NULL AND is_active = 1",
                (role, now, now, user_id),
            )
            if not cur.rowcount:
                return None
            if audit is not None:
                self._write_audit(conn, audit, user_id, now)
            return self._fetch(conn, user_id)

        return self._run(op)

    def clear_role_request(self, user_id: int, **guards) -> Optional[AccountRecord]:
        """Reject a pending role request; the role stays unchanged."""
        return self._update(
            user_id, "requested_role = NULL, role_requested_at = NULL", (), **guards
        )

    def upgrade_password_hash(self, user_id: int, current_hash: str, new_hash: str) -> bool:
        """Replace the hash of the *same* password (stronger parameters). Only
        when the stored hash is still *current_hash*: a concurrent password
        change or reset always wins."""
        return bool(self._run(
            lambda conn: conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?",
                (new_hash, user_id, current_hash),
            ).rowcount,
            default=0,
        ))

    def record_login(self, user_id: int) -> None:
        """Note a completed sign-in (callers: after the second factor, if any)."""
        self._run(lambda conn: conn.execute(
            "UPDATE users SET last_login_at = ? WHERE id = ?", (self._now(), user_id)
        ))

    def set_active(self, user_id: int, active: bool, **guards) -> Optional[AccountRecord]:
        return self._update(user_id, "is_active = ?", (1 if active else 0,), **guards)

    def admin_revoke_sessions(self, user_id: int, **guards) -> Optional[AccountRecord]:
        """End every session of an account (see :meth:`revoke_sessions`)."""
        return self._update(user_id, _REVOKE_SESSIONS, (self._now(),), **guards)

    def admin_reset_mfa(
        self, user_id: int, *, audit: Optional["AuditEntry"] = None, **guards
    ) -> Optional[AccountRecord]:
        """Remove an *enabled* second factor and its recovery codes and end
        the account's sessions, as one change. ``None``: guarded, missing, or
        no second factor is enabled."""
        where, params = _guarded_where(user_id, **guards)

        def op(conn: sqlite3.Connection) -> Optional[AccountRecord]:
            now = self._now()
            if not conn.execute(
                f"UPDATE users SET {_REVOKE_SESSIONS}, updated_at = ? WHERE {where} "  # nosec B608  # constant _REVOKE_SESSIONS; WHERE from _guarded_where
                "AND EXISTS (SELECT 1 FROM mfa_credentials m WHERE m.user_id = users.id "
                "AND m.enabled_at IS NOT NULL)",
                (now, now, *params),
            ).rowcount:
                return None
            conn.execute("DELETE FROM mfa_credentials WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id = ?", (user_id,))
            if audit is not None:
                self._write_audit(conn, audit, user_id, now)
            return self._fetch(conn, user_id)

        return self._run(op)

    def admin_issue_reset_code(
        self, user_id: int, code_hash: str, *, ttl_seconds: int, cooldown_seconds: int,
        audit: Optional["AuditEntry"] = None, **guards,
    ) -> Optional[AccountRecord]:
        """Store a password-reset code for an active, verified account and
        return the account as it is now (the address to send to). ``None``:
        guarded, missing, inactive or unverified. Raises
        :class:`CodeThrottled` (nothing changed) within the code limits."""
        where, params = _guarded_where(user_id, **guards)

        def op(conn: sqlite3.Connection) -> Optional[AccountRecord]:
            now = self._now()
            if not conn.execute(
                f"UPDATE users SET updated_at = ? WHERE {where} "  # nosec B608  # fixed clauses from _guarded_where
                "AND is_active = 1 AND email_verified_at IS NOT NULL",
                (now, *params),
            ).rowcount:
                return None
            if not self._issue_code(
                conn, user_id, PURPOSE_PASSWORD_RESET, code_hash,
                ttl_seconds=ttl_seconds, cooldown_seconds=cooldown_seconds,
            ):
                raise CodeThrottled()  # rolls the transaction back
            if audit is not None:
                self._write_audit(conn, audit, user_id, now)
            return self._fetch(conn, user_id)

        return self._run(op)

    # ------------------------------------------------------------------
    # Administrator settings, announcement, statistics
    # ------------------------------------------------------------------

    @staticmethod
    def _registration_open(conn: sqlite3.Connection) -> bool:
        row = conn.execute(
            "SELECT value FROM app_settings WHERE key = ?", (_REGISTRATION_KEY,)
        ).fetchone()
        return row is None or row[0] == "open"

    def registration_open(self) -> bool:
        """The administrators' switch (the environment has its own; both must
        allow it). Open until someone closes it."""
        return bool(self._run(self._registration_open, default=True))

    def set_registration_open(self, is_open: bool, *, audit: AuditEntry) -> bool:
        """Open or close registration; ``False`` (and no audit record) when it
        already was in that state."""
        value, other = ("open", "closed") if is_open else ("closed", "open")

        def op(conn: sqlite3.Connection) -> bool:
            if self._registration_open(conn) == is_open:
                return False
            now = self._now()
            conn.execute(
                "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value, "
                "updated_at = excluded.updated_at",
                (_REGISTRATION_KEY, value, now),
            )
            self._write_audit(
                conn, dataclasses.replace(audit, detail=f"{other}->{value}"), None, now
            )
            return True

        return bool(self._run(op, create=True))

    def get_announcement(self) -> Optional[Announcement]:
        """The announcement, unless there is none or it has expired."""
        row = self._run(lambda conn: conn.execute(
            "SELECT message, level, expires_at, published_at FROM announcements "
            "WHERE is_current = 1 AND (expires_at IS NULL OR expires_at > ?)", (self._now(),)
        ).fetchone())
        return Announcement(*row) if row else None

    @staticmethod
    def _end_announcement(conn: sqlite3.Connection, reason: str, now: int) -> bool:
        """Move the current announcement to the history. ``False`` when none
        was active; one that had expired stays "expired", not *reason*."""
        ended = conn.execute(
            "UPDATE announcements SET is_current = NULL, ended_at = ?, end_reason = ? "
            "WHERE is_current = 1 AND (expires_at IS NULL OR expires_at > ?)",
            (now, reason, now),
        ).rowcount
        conn.execute("UPDATE announcements SET is_current = NULL WHERE is_current = 1")
        return bool(ended)

    @staticmethod
    def _is_admin(conn: sqlite3.Connection, actor_id: int) -> bool:
        return conn.execute(f"SELECT {_ACTOR_IS_ADMIN}", (actor_id,)).fetchone()[0] == 1

    def set_announcement(
        self, message: str, level: str, expires_at: Optional[int], *,
        actor_id: int, audit: AuditEntry,
    ) -> Optional[Announcement]:
        """Publish an announcement; the one before goes to the history.
        ``None``: the acting account is not (or no longer) an active stored
        admin."""

        def op(conn: sqlite3.Connection) -> Optional[Announcement]:
            if not self._is_admin(conn, actor_id):
                return None
            now = self._now()
            self._end_announcement(conn, "replaced", now)
            conn.execute(
                "INSERT INTO announcements (message, level, published_at, expires_at, is_current) "
                "VALUES (?, ?, ?, ?, 1)",
                (message, level, now, expires_at),
            )
            self._write_audit(conn, audit, None, now)
            return Announcement(message, level, expires_at, now)

        return self._run(op, create=True)

    def clear_announcement(self, *, actor_id: int, audit: AuditEntry) -> bool:
        """Take the active announcement down (it stays in the history).
        ``False`` when nothing was active (also when the acting account is no
        active stored admin)."""

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            if not self._is_admin(conn, actor_id) or not self._end_announcement(conn, "removed", now):
                return False
            self._write_audit(conn, audit, None, now)
            return True

        return bool(self._run(op, default=False))

    def delete_announcement(self, announcement_id: int, *, actor_id: int, audit: AuditEntry) -> bool:
        """Delete one announcement for good, active or not. ``False`` when it
        does not exist or the acting account is no active stored admin."""

        def op(conn: sqlite3.Connection) -> bool:
            if not conn.execute(
                f"DELETE FROM announcements WHERE id = ? AND {_ACTOR_IS_ADMIN}",  # nosec B608  # constant _ACTOR_IS_ADMIN
                (announcement_id, actor_id),
            ).rowcount:
                return False
            self._write_audit(conn, audit, None, self._now())
            return True

        return bool(self._run(op, default=False))

    @staticmethod
    def _announcement_history(
        conn: sqlite3.Connection, user_id: Optional[int], now: int
    ) -> list[PastAnnouncement]:
        # An account has nothing to catch up on from before it existed.
        reader = None if user_id is None else conn.execute(
            "SELECT u.created_at, COALESCE(r.last_read_id, 0) FROM users u "
            "LEFT JOIN announcement_reads r ON r.user_id = u.id WHERE u.id = ?", (user_id,)
        ).fetchone()
        items = []
        for row in conn.execute(
            "SELECT id, message, level, published_at, expires_at, ended_at, end_reason "
            "FROM announcements ORDER BY id DESC LIMIT ?", (ANNOUNCEMENT_HISTORY_MAX,)
        ):
            expired = row[4] is not None and row[4] <= now
            status = row[6] or ("expired" if expired else "active")
            read = None if reader is None else (
                row[0] <= reader[1] or row[3] < reader[0] or status == "removed"
            )
            items.append(PastAnnouncement(*row[:6], status=status, read=read))
        return items

    def announcement_history(self, user_id: Optional[int]) -> list[PastAnnouncement]:
        """The newest announcements, newest first. *user_id* None: a reader
        without a stored account (``read`` is None)."""
        return self._run(
            lambda conn: self._announcement_history(conn, user_id, self._now()), default=[]
        )

    def mark_announcements_read(self, user_id: int, up_to_id: int) -> int:
        """Remember that everything up to *up_to_id* was read (never less than
        before, never beyond what exists); returns what is still unread."""

        def op(conn: sqlite3.Connection) -> int:
            now = self._now()
            conn.execute(
                "INSERT INTO announcement_reads (user_id, last_read_id, read_at) "
                "SELECT id, MIN(?, (SELECT COALESCE(MAX(id), 0) FROM announcements)), ? "
                "FROM users WHERE id = ? "
                "ON CONFLICT (user_id) DO UPDATE SET read_at = excluded.read_at, "
                "last_read_id = MAX(last_read_id, excluded.last_read_id)",
                (up_to_id, now, user_id),
            )
            return sum(
                item.read is False for item in self._announcement_history(conn, user_id, now)
            )

        return int(self._run(op, default=0))

    def stats(self) -> StoreStats:
        def op(conn: sqlite3.Connection) -> StoreStats:
            def pragma(name: str) -> int:
                return int(conn.execute(f"PRAGMA {name}").fetchone()[0])

            counts = dict.fromkeys(STORED_ROLES, 0)
            counts.update(conn.execute("SELECT role, COUNT(*) FROM users GROUP BY role"))
            return StoreStats(
                pragma("user_version"), pragma("page_count") * pragma("page_size"), counts
            )

        return self._run(op, default=StoreStats(None, 0, dict.fromkeys(STORED_ROLES, 0)))

    # ------------------------------------------------------------------
    # Self-service (account owner) — callers verify the current password
    # ------------------------------------------------------------------

    def change_password(self, user_id: int, current_hash: str, new_hash: str) -> bool:
        """Replace the password, only if it is still *current_hash* (a
        concurrent change or reset wins). Outstanding reset codes end too."""

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            changed = conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? "
                "WHERE id = ? AND password_hash = ?",
                (new_hash, now, user_id, current_hash),
            ).rowcount
            if changed:
                conn.execute(
                    "UPDATE account_codes SET consumed_at = ? WHERE user_id = ? "
                    "AND purpose = ? AND consumed_at IS NULL",
                    (now, user_id, PURPOSE_PASSWORD_RESET),
                )
            return bool(changed)

        return bool(self._run(op, default=False))

    def set_pending_email(self, user_id: int, email: str) -> bool:
        """Remember *email* as the address waiting for its code. ``False``
        when another account already uses it (the caller answers the same
        way either way, so nothing about that account is revealed)."""

        def op(conn: sqlite3.Connection) -> bool:
            if conn.execute(
                "SELECT 1 FROM users WHERE email = ? AND id != ?", (email, user_id)
            ).fetchone():
                return False
            return bool(conn.execute(
                "UPDATE users SET pending_email = ?, updated_at = ? WHERE id = ?",
                (email, self._now(), user_id),
            ).rowcount)

        return bool(self._run(op, default=False))

    def confirm_email_change(
        self, user_id: int, code_hash: str, *, max_attempts: int,
        expected_pending: Optional[str] = None,
    ) -> Optional[str]:
        """Consume the code sent to the pending address and switch to it.
        Returns the *old* address on success, ``None`` otherwise (wrong or
        expired code, nothing pending, or the address was taken meanwhile)."""

        def op(conn: sqlite3.Connection) -> Optional[str]:
            row = conn.execute(
                "SELECT email, pending_email FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if row is None or not row[1]:
                return None
            # The code is bound to the address it was sent to: a pending
            # address switched since then is not the one being confirmed.
            if expected_pending is not None and row[1] != expected_pending:
                return None
            if not self._consume(
                conn, user_id, PURPOSE_EMAIL_VERIFICATION, code_hash, max_attempts
            ):
                return None
            if conn.execute(
                "SELECT 1 FROM users WHERE email = ? AND id != ?", (row[1], user_id)
            ).fetchone():
                conn.execute("UPDATE users SET pending_email = NULL WHERE id = ?", (user_id,))
                return None
            now = self._now()
            conn.execute(
                "UPDATE users SET email = pending_email, pending_email = NULL, "
                "email_verified_at = COALESCE(email_verified_at, ?), updated_at = ? "
                "WHERE id = ?",
                (now, now, user_id),
            )
            return row[0]

        return self._run(op)

    def revoke_sessions(self, user_id: int) -> bool:
        """"Sign out everywhere": moves the timestamp that is part of every
        token's credential fingerprint, so all issued tokens stop matching."""

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            return bool(conn.execute(
                f"UPDATE users SET {_REVOKE_SESSIONS}, updated_at = ? WHERE id = ?",  # nosec B608  # constant _REVOKE_SESSIONS
                (now, now, user_id),
            ).rowcount)

        return bool(self._run(op, default=False))

    def delete_own_account(
        self, user_id: int, current_hash: str, *, audit: Optional["AuditEntry"] = None
    ) -> bool:
        """Delete the account (codes and provider keys cascade) if the
        password is still *current_hash* and it is not an admin. The
        username stays reserved like a never-verified one's; *audit* is
        written in the same transaction."""

        def op(conn: sqlite3.Connection) -> bool:
            row = conn.execute(
                "SELECT username FROM users WHERE id = ? AND password_hash = ? "
                "AND role != 'admin'",
                (user_id, current_hash),
            ).fetchone()
            if row is None:
                return False
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            now = self._now()
            self._reserve_username(conn, row[0], now)
            if audit is not None:
                self._write_audit(conn, audit, user_id, now, target_username=row[0])
            return True

        return bool(self._run(op, default=False))

    # ------------------------------------------------------------------
    # Admin: audit / MFA / delete
    # ------------------------------------------------------------------

    @staticmethod
    def _write_audit(
        conn: sqlite3.Connection, entry: "AuditEntry", target_id: Optional[int], now: int,
        *, target_username: Optional[str] = None,
    ) -> None:
        """Insert *entry* with the target's current name; a caller that has
        already deleted the account passes *target_username*."""
        detail = entry.detail[:AUDIT_DETAIL_MAX] if entry.detail else None
        conn.execute(
            "INSERT INTO admin_audit (at, actor, actor_account_id, target_id, action, "
            "detail, target_username) VALUES (?, ?, ?, ?, ?, ?, "
            "COALESCE(?, (SELECT username FROM users WHERE id = ?)))",
            (now, entry.actor, entry.actor_account_id, target_id, entry.action, detail,
             target_username, target_id),
        )

    def record_audit(self, entry: AuditEntry, target_id: Optional[int]) -> None:
        """Record *entry* on its own (for changes made outside this store)."""
        self._run(
            lambda conn: self._write_audit(conn, entry, target_id, self._now()), create=True
        )

    def list_audit(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        actions: Sequence[str] = (),
        account_id: Optional[int] = None,
        since: Optional[int] = None,
        until: Optional[int] = None,
        manager_view: bool = False,
    ) -> tuple[list[AuditRecord], int]:
        """
        A page of the audit log, newest first, and the number of rows that
        match the filters: any of *actions*, *account_id* as target or actor,
        and ``since <= at < until`` (epoch seconds). *manager_view* leaves out
        what a manager may not see, from the page and the number alike.
        """
        limit = min(max(int(limit), 1), 200)
        offset = max(int(offset), 0)
        where, params = self._audit_where(actions, account_id, since, until)
        if manager_view:
            where = f"{_MANAGER_AUDIT} AND {where}"
        return self._run(
            lambda conn: self._audit_rows(conn, where, params, limit, offset),
            default=([], 0),
        )

    def export_audit(
        self,
        *,
        actions: Sequence[str] = (),
        account_id: Optional[int] = None,
        since: Optional[int] = None,
        until: Optional[int] = None,
        audit: AuditEntry,
    ) -> tuple[list[AuditRecord], int]:
        """Like :meth:`list_audit`, but the newest :data:`AUDIT_EXPORT_MAX`
        rows at once. The export is itself recorded (*audit*, plus the number
        of rows) in the same transaction; that record is not in the result."""
        where, params = self._audit_where(actions, account_id, since, until)

        def op(conn: sqlite3.Connection):
            rows, total = self._audit_rows(conn, where, params, AUDIT_EXPORT_MAX, 0)
            detail = f"rows={len(rows)} total={total}"
            self._write_audit(
                conn, dataclasses.replace(audit, detail=detail), None, self._now()
            )
            return rows, total

        return self._run(op, create=True)

    @staticmethod
    def _audit_where(
        actions: Sequence[str], account_id: Optional[int],
        since: Optional[int], until: Optional[int],
    ) -> tuple[str, list]:
        # Fixed SQL fragments only; every value is bound.
        clauses, params = ["1 = 1"], []
        if actions:
            clauses.append(f"a.action IN ({', '.join('?' * len(actions))})")
            params.extend(actions)
        if account_id is not None:
            clauses.append("(a.target_id = ? OR a.actor_account_id = ?)")
            params.extend((account_id, account_id))
        if since is not None:
            clauses.append("a.at >= ?")
            params.append(since)
        if until is not None:
            clauses.append("a.at < ?")
            params.append(until)
        return " AND ".join(clauses), params

    @staticmethod
    def _audit_rows(
        conn: sqlite3.Connection, where: str, params: list, limit: int, offset: int
    ) -> tuple[list[AuditRecord], int]:
        total = conn.execute(
            f"SELECT COUNT(*) FROM admin_audit a WHERE {where}", params  # nosec B608  # fixed clauses from _audit_where / _MANAGER_AUDIT
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT a.id, a.at, a.actor, a.actor_account_id, a.target_id, a.action, "  # nosec B608  # fixed clauses from _audit_where / _MANAGER_AUDIT
            "a.detail, COALESCE(a.target_username, u.username), u.id IS NOT NULL "
            "FROM admin_audit a LEFT JOIN users u ON u.id = a.target_id "
            f"WHERE {where} ORDER BY a.id DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
        return [AuditRecord(*row[:8], target_exists=bool(row[8])) for row in rows], total

    def delete_user(
        self,
        user_id: int,
        *,
        target_roles: Optional[Sequence[str]] = None,
        not_username: Optional[str] = None,
        actor_id: Optional[int] = None,
        audit: Optional[AuditEntry] = None,
        release_username: bool = False,
    ) -> Optional[AccountRecord]:
        """
        Delete an account (its codes, provider keys and MFA rows cascade) and
        hold its username for a day, so nobody can take the name over at once;
        with *release_username* the name is free immediately. The record's
        detail is written here: the name and role the account really had.
        The guards are part of the ``DELETE`` itself (as in :meth:`_update`);
        *audit* is written in the same transaction. Returns the deleted
        account, or ``None`` when no row matched (missing or guarded).
        """
        where, params = _guarded_where(
            user_id, target_roles=target_roles, not_username=not_username,
            actor_id=actor_id,
        )

        def op(conn: sqlite3.Connection) -> Optional[AccountRecord]:
            record = self._fetch(conn, user_id)
            if record is None:
                return None
            if not conn.execute(f"DELETE FROM users WHERE {where}", params).rowcount:  # nosec B608  # fixed clauses from _guarded_where
                return None
            now = self._now()
            if release_username:
                conn.execute(
                    "DELETE FROM username_reservations WHERE username = ?", (record.username,)
                )
            else:
                self._reserve_username(conn, record.username, now)
            if audit is not None:
                detail = f"username={record.username} role={record.role}"
                if release_username:
                    detail += " username_released=true"
                self._write_audit(
                    conn, dataclasses.replace(audit, detail=detail), user_id, now,
                    target_username=record.username,
                )
            return record

        return self._run(op)

    def get_mfa(self, user_id: int) -> Optional[MfaRecord]:
        row = self._run(lambda conn: conn.execute(
            "SELECT created_at, enabled_at, last_step, nonce, ciphertext "
            "FROM mfa_credentials WHERE user_id = ?", (user_id,)
        ).fetchone())
        return MfaRecord(*row) if row else None

    def mfa_begin(self, user_id: int, nonce: bytes, ciphertext: bytes) -> bool:
        """Store a new *pending* secret (replacing a pending one). Refused
        (False) while a secret is enabled: it must be disabled first."""

        def op(conn: sqlite3.Connection) -> bool:
            if conn.execute(
                "SELECT 1 FROM mfa_credentials WHERE user_id = ? AND enabled_at IS NOT NULL",
                (user_id,),
            ).fetchone():
                return False
            conn.execute("DELETE FROM mfa_credentials WHERE user_id = ?", (user_id,))
            conn.execute(
                "INSERT INTO mfa_credentials (user_id, nonce, ciphertext, created_at) "
                "VALUES (?, ?, ?, ?)",
                (user_id, nonce, ciphertext, self._now()),
            )
            return True

        return bool(self._run(op, default=False))

    def mfa_activate(
        self,
        user_id: int,
        step: int,
        recovery_hashes: list[str],
        *,
        audit: Optional[AuditEntry] = None,
    ) -> bool:
        """Enable the pending secret, proven by a code of time *step* (which
        is thereby used), and store the recovery-code digests. One-shot."""

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            if not conn.execute(
                "UPDATE mfa_credentials SET enabled_at = ?, last_step = ? "
                "WHERE user_id = ? AND enabled_at IS NULL",
                (now, step, user_id),
            ).rowcount:
                return False
            conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id = ?", (user_id,))
            conn.executemany(
                "INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (?, ?)",
                [(user_id, h) for h in recovery_hashes],
            )
            if audit is not None:
                self._write_audit(conn, audit, user_id, now)
            return True

        return bool(self._run(op, default=False))

    def mfa_disable(self, user_id: int, *, audit: Optional[AuditEntry] = None) -> bool:
        """Remove the account's TOTP secret and recovery codes."""

        def op(conn: sqlite3.Connection) -> bool:
            removed = conn.execute(
                "DELETE FROM mfa_credentials WHERE user_id = ?", (user_id,)
            ).rowcount
            conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id = ?", (user_id,))
            if removed and audit is not None:
                self._write_audit(conn, audit, user_id, self._now())
            return bool(removed)

        return bool(self._run(op, default=False))

    def mfa_claim_step(self, user_id: int, step: int) -> bool:
        """Accept a code of time *step* once: only a step newer than the last
        one used (so neither a replay nor an older code gets in)."""
        return bool(self._run(
            lambda conn: conn.execute(
                "UPDATE mfa_credentials SET last_step = ? WHERE user_id = ? "
                "AND enabled_at IS NOT NULL AND (last_step IS NULL OR last_step < ?)",
                (step, user_id, step),
            ).rowcount,
            default=0,
        ))

    def mfa_use_recovery_code(self, user_id: int, code_hash: str) -> bool:
        """Consume one unused recovery code of this account."""
        return bool(self._run(
            lambda conn: conn.execute(
                "UPDATE mfa_recovery_codes SET used_at = ? WHERE id = ("
                "SELECT id FROM mfa_recovery_codes WHERE user_id = ? AND code_hash = ? "
                "AND used_at IS NULL LIMIT 1)",
                (self._now(), user_id, code_hash),
            ).rowcount,
            default=0,
        ))

    def mfa_recovery_codes_left(self, user_id: int) -> int:
        return int(self._run(
            lambda conn: conn.execute(
                "SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL",
                (user_id,),
            ).fetchone()[0],
            default=0,
        ))

    def mfa_record_failure(self, subject: str) -> None:
        """Count a failed second-factor attempt (old ones are pruned)."""

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            conn.execute("DELETE FROM mfa_failures WHERE at < ?", (now - _DAY_SECONDS,))
            conn.execute("INSERT INTO mfa_failures (subject, at) VALUES (?, ?)", (subject, now))

        self._run(op, create=True)

    def claim_notice(self, user_id: int, kind: str, *, cooldown_seconds: int) -> bool:
        """True (and recorded) when no notice of *kind* went to this account
        within *cooldown_seconds* — one atomic statement, so concurrent
        requests cannot both send it."""
        now = self._now()
        return bool(self._run(
            lambda conn: conn.execute(
                "INSERT INTO account_notices (user_id, kind, sent_at) VALUES (?, ?, ?) "
                "ON CONFLICT (user_id, kind) DO UPDATE SET sent_at = excluded.sent_at "
                "WHERE account_notices.sent_at <= ?",
                (user_id, kind, now, now - cooldown_seconds),
            ).rowcount,
            create=True, default=0,
        ))

    def mfa_recent_failures(self, subject: str, *, window_seconds: int) -> int:
        return int(self._run(
            lambda conn: conn.execute(
                "SELECT COUNT(*) FROM mfa_failures WHERE subject = ? AND at > ?",
                (subject, self._now() - window_seconds),
            ).fetchone()[0],
            default=0,
        ))

    # ------------------------------------------------------------------
    # Users' own provider API keys (ciphertext only)
    # ------------------------------------------------------------------

    @staticmethod
    def _check_provider(provider: str) -> None:
        if provider not in PROVIDER_IDS:
            raise ValueError("unsupported provider")

    def list_provider_keys(self, user_id: int) -> list[ProviderKeyRecord]:
        return self._run(
            lambda conn: [
                ProviderKeyRecord(
                    provider=r[0], status=r[1], last4=r[2], updated_at=r[3],
                    checked_at=r[4], nonce=bytes(r[5]), ciphertext=bytes(r[6]),
                )
                for r in conn.execute(
                    "SELECT provider, status, last4, updated_at, checked_at, nonce, "
                    "ciphertext FROM provider_keys WHERE user_id = ? ORDER BY provider",
                    (user_id,),
                ).fetchall()
            ],
            default=[],
        )

    def save_provider_key(
        self, user_id: int, provider: str, nonce: bytes, ciphertext: bytes,
        *, last4: Optional[str], fingerprint: Optional[str] = None,
    ) -> None:
        """Insert or replace the user's key; a new key starts unverified.

        Raises :class:`ProviderKeyInUse` when another account stores the key
        with the same *fingerprint* (enforced by a unique index, atomically).
        """
        self._check_provider(provider)

        def op(conn: sqlite3.Connection) -> None:
            self._forget_other_key(conn, user_id, provider, fingerprint)
            conn.execute(
                "INSERT INTO provider_keys (user_id, provider, nonce, ciphertext, last4, "
                "fingerprint, status, checked_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, "
                "'saved_unverified', NULL, ?) ON CONFLICT (user_id, provider) DO UPDATE SET "
                "nonce = excluded.nonce, ciphertext = excluded.ciphertext, "
                "last4 = excluded.last4, fingerprint = excluded.fingerprint, "
                "status = 'saved_unverified', checked_at = NULL, "
                "updated_at = excluded.updated_at",
                (user_id, provider, nonce, ciphertext, last4, fingerprint, self._now()),
            )

        try:
            self._run(op, create=True)
        except sqlite3.IntegrityError as exc:
            raise ProviderKeyInUse() from exc

    @staticmethod
    def _forget_other_key(
        conn: sqlite3.Connection, user_id: int, provider: str, fingerprint: Optional[str]
    ) -> None:
        """Delete the counts and quota of the stored key, in the transaction
        that replaces or deletes it, unless the new key (*fingerprint*) is the
        same one."""
        if fingerprint is not None and conn.execute(
            "SELECT 1 FROM provider_keys WHERE user_id = ? AND provider = ? AND fingerprint = ?",
            (user_id, provider, fingerprint),
        ).fetchone():
            return
        for table in ("provider_usage_daily", "provider_quota"):
            conn.execute(
                f"DELETE FROM {table} WHERE user_id = ? AND provider = ?", (user_id, provider)  # nosec B608  # table names from the literal tuple above
            )

    def provider_key_holder(self, provider: str, fingerprint: str) -> Optional[int]:
        """The account that stores the key with this *fingerprint*, if any."""
        self._check_provider(provider)
        row = self._run(lambda conn: conn.execute(
            "SELECT user_id FROM provider_keys WHERE provider = ? AND fingerprint = ?",
            (provider, fingerprint),
        ).fetchone())
        return row[0] if row else None

    def save_verified_provider_key(
        self, user_id: int, provider: str, nonce: bytes, ciphertext: bytes,
        *, last4: Optional[str], fingerprint: str,
        replaces: Optional["ProviderKeyRecord"],
    ) -> bool:
        """
        Store a key its provider has just accepted, in place of *replaces*
        (``None``: there was no key). ``False``, and nothing stored, when the
        account's key is no longer that one: the check takes seconds, and a
        key saved or deleted meanwhile wins. Neither is anything stored for an
        administrator (they cannot analyse), promoted meanwhile or not. Raises
        :class:`ProviderKeyInUse` when another account stores the key.
        """
        self._check_provider(provider)

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            if replaces is None:
                return bool(conn.execute(
                    "INSERT INTO provider_keys (user_id, provider, nonce, ciphertext, last4, "
                    "fingerprint, status, checked_at, updated_at) "
                    "SELECT id, ?, ?, ?, ?, ?, 'verified', ?, ? FROM users "
                    "WHERE id = ? AND role != 'admin' "
                    "ON CONFLICT (user_id, provider) DO NOTHING",
                    (provider, nonce, ciphertext, last4, fingerprint, now, now, user_id),
                ).rowcount)
            if not conn.execute(
                "SELECT 1 FROM provider_keys WHERE user_id = ? AND provider = ? AND nonce = ? "  # nosec B608  # constant _OWNER_NOT_ADMIN
                f"AND ciphertext = ? AND {_OWNER_NOT_ADMIN}",
                (user_id, provider, replaces.nonce, replaces.ciphertext),
            ).fetchone():
                return False
            self._forget_other_key(conn, user_id, provider, fingerprint)
            return bool(conn.execute(
                "UPDATE provider_keys SET nonce = ?, ciphertext = ?, last4 = ?, "  # nosec B608  # constant _OWNER_NOT_ADMIN
                "fingerprint = ?, status = 'verified', checked_at = ?, updated_at = ? "
                "WHERE user_id = ? AND provider = ? AND nonce = ? AND ciphertext = ? "
                f"AND {_OWNER_NOT_ADMIN}",
                (nonce, ciphertext, last4, fingerprint, now, now,
                 user_id, provider, replaces.nonce, replaces.ciphertext),
            ).rowcount)

        try:
            return bool(self._run(op, default=False))
        except sqlite3.IntegrityError as exc:
            raise ProviderKeyInUse() from exc

    def provider_keys_without_fingerprint(self) -> list[UnfingerprintedKey]:
        """Keys stored before fingerprints existed (for the start-up backfill)."""
        return self._run(
            lambda conn: [
                UnfingerprintedKey(user_id=r[0], provider=r[1], nonce=bytes(r[2]), ciphertext=bytes(r[3]))
                for r in conn.execute(
                    "SELECT user_id, provider, nonce, ciphertext FROM provider_keys "
                    "WHERE fingerprint IS NULL"
                ).fetchall()
            ],
            default=[],
        )

    def set_provider_key_fingerprint(self, user_id: int, provider: str, fingerprint: str) -> bool:
        """Set a missing fingerprint; ``False`` when another account holds the key."""
        self._check_provider(provider)
        try:
            return bool(self._run(
                lambda conn: conn.execute(
                    "UPDATE provider_keys SET fingerprint = ? "
                    "WHERE user_id = ? AND provider = ? AND fingerprint IS NULL",
                    (fingerprint, user_id, provider),
                ).rowcount,
                default=0,
            ))
        except sqlite3.IntegrityError:
            return False

    def set_provider_key_status(
        self, user_id: int, provider: str, status: str,
        *, tried: Optional["ProviderKeyRecord"] = None,
    ) -> bool:
        """Record a check's result. With *tried* only while exactly that key
        is still stored (checked in the ``UPDATE``), so the result of an old
        key never lands on its replacement. Never for an administrator's key:
        it stays as it is until the account may analyse again."""
        self._check_provider(provider)
        if status not in PROVIDER_KEY_STATUSES:
            raise ValueError("unsupported key status")
        return bool(self._run(
            lambda conn: conn.execute(
                "UPDATE provider_keys SET status = ?, checked_at = ? "  # nosec B608  # constant _OWNER_NOT_ADMIN
                "WHERE user_id = ? AND provider = ? AND (? OR (nonce = ? AND ciphertext = ?)) "
                f"AND {_OWNER_NOT_ADMIN}",
                (status, self._now(), user_id, provider, tried is None,
                 tried and tried.nonce, tried and tried.ciphertext),
            ).rowcount,
            default=0,
        ))

    def delete_provider_key(self, user_id: int, provider: str) -> bool:
        self._check_provider(provider)

        def op(conn: sqlite3.Connection) -> int:
            self._forget_other_key(conn, user_id, provider, None)
            return conn.execute(
                "DELETE FROM provider_keys WHERE user_id = ? AND provider = ?",
                (user_id, provider),
            ).rowcount

        return bool(self._run(op, default=0))

    # ------------------------------------------------------------------
    # One-time codes
    # ------------------------------------------------------------------

    def issue_code(
        self,
        user_id: int,
        purpose: str,
        code_hash: str,
        *,
        ttl_seconds: int,
        cooldown_seconds: int = 0,
    ) -> bool:
        """
        Store a new code for (*user_id*, *purpose*), superseding older ones.

        Returns ``False`` (and stores nothing) when a code for the same
        purpose was issued less than *cooldown_seconds* ago.
        """

        return bool(self._run(
            lambda conn: self._issue_code(
                conn, user_id, purpose, code_hash,
                ttl_seconds=ttl_seconds, cooldown_seconds=cooldown_seconds,
            ),
            default=False,
        ))

    def _issue_code(
        self, conn: sqlite3.Connection, user_id: int, purpose: str, code_hash: str,
        *, ttl_seconds: int, cooldown_seconds: int,
    ) -> bool:
        """:meth:`issue_code` inside the caller's transaction."""
        now = self._now()
        sent_today = conn.execute(
            "SELECT COUNT(*) FROM account_codes WHERE user_id = ? AND purpose = ? "
            "AND created_at > ?",
            (user_id, purpose, now - _DAY_SECONDS),
        ).fetchone()[0]
        if sent_today >= MAX_CODES_PER_DAY:
            return False
        expires_at = now + ttl_seconds
        if purpose == PURPOSE_EMAIL_VERIFICATION:
            row = conn.execute(
                "SELECT created_at, email_verified_at FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            # Past the fixed TTL a never-verified account gets no new
            # code: it can only expire (and be registered again). Before
            # it, a code is valid until the TTL at the latest.
            if row is None:
                return False
            if row[1] is None:
                deadline = row[0] + UNVERIFIED_ACCOUNT_TTL_SECONDS
                if deadline <= now:  # nothing usable left to send
                    return False
                expires_at = min(expires_at, deadline)
        if cooldown_seconds > 0:
            recent = conn.execute(
                "SELECT 1 FROM account_codes WHERE user_id = ? AND purpose = ? "
                "AND created_at > ?",
                (user_id, purpose, now - cooldown_seconds),
            ).fetchone()
            if recent:
                return False
        conn.execute(
            "UPDATE account_codes SET consumed_at = ? WHERE user_id = ? "
            "AND purpose = ? AND consumed_at IS NULL",
            (now, user_id, purpose),
        )
        conn.execute(
            "INSERT INTO account_codes (user_id, purpose, code_hash, "
            "created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, purpose, code_hash, now, expires_at),
        )
        # Old codes are only history: keep the table small, but keep the
        # last day (the daily caps count it).
        conn.execute(
            "DELETE FROM account_codes WHERE created_at < ?", (now - 2 * _DAY_SECONDS,)
        )
        return True

    def _consume(
        self, conn: sqlite3.Connection, user_id: int, purpose: str,
        code_hash: str, max_attempts: int,
    ) -> bool:
        """Consume the active code if *code_hash* matches; count a miss."""
        now = self._now()
        row = conn.execute(
            "SELECT id, code_hash, attempts FROM account_codes WHERE user_id = ? "
            "AND purpose = ? AND consumed_at IS NULL AND expires_at > ? "
            "ORDER BY id DESC LIMIT 1",
            (user_id, purpose, now),
        ).fetchone()
        if row is None:
            return False
        code_id, stored, attempts = row
        if attempts >= max_attempts:
            conn.execute(
                "UPDATE account_codes SET consumed_at = ? WHERE id = ?", (now, code_id)
            )
            return False
        if not hmac.compare_digest(stored, code_hash):
            attempts += 1
            conn.execute(
                "UPDATE account_codes SET attempts = ?, consumed_at = ? WHERE id = ?",
                (attempts, now if attempts >= max_attempts else None, code_id),
            )
            return False
        conn.execute(
            "UPDATE account_codes SET consumed_at = ? WHERE id = ?", (now, code_id)
        )
        return True

    def verify_email(self, user_id: int, code_hash: str, *, max_attempts: int) -> bool:
        def op(conn: sqlite3.Connection) -> bool:
            if not self._consume(
                conn, user_id, PURPOSE_EMAIL_VERIFICATION, code_hash, max_attempts
            ):
                return False
            now = self._now()
            conn.execute(
                "UPDATE users SET email_verified_at = COALESCE(email_verified_at, ?), "
                "updated_at = ? WHERE id = ?",
                (now, now, user_id),
            )
            return True

        return bool(self._run(op, default=False))

    def reset_password(
        self, user_id: int, code_hash: str, new_password_hash: str, *, max_attempts: int
    ) -> bool:
        """Replace the password when the reset code matches. Proving control
        of the mailbox also verifies the address; every outstanding code for
        the account is invalidated."""

        def op(conn: sqlite3.Connection) -> bool:
            if not self._consume(
                conn, user_id, PURPOSE_PASSWORD_RESET, code_hash, max_attempts
            ):
                return False
            now = self._now()
            conn.execute(
                "UPDATE users SET password_hash = ?, "
                "email_verified_at = COALESCE(email_verified_at, ?), "
                "updated_at = ? WHERE id = ?",
                (new_password_hash, now, now, user_id),
            )
            conn.execute(
                "UPDATE account_codes SET consumed_at = ? WHERE user_id = ? "
                "AND consumed_at IS NULL",
                (now, user_id),
            )
            return True

        return bool(self._run(op, default=False))
