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
transaction; migrations only ever add — nothing is dropped or rewritten. A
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

import hmac
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Union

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
#: username and e-mail (prevents squatting someone else's address).
UNVERIFIED_ACCOUNT_TTL_SECONDS = 86_400
_DAY_SECONDS = 86_400

#: Providers a user may store an API key for (``RiskDTO.breakdown`` ids).
PROVIDER_IDS = ("virustotal", "abuseipdb", "shodan", "otx", "greynoise", "zerobounce")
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
)

#: The schema version this code writes and understands.
SCHEMA_VERSION = len(_MIGRATIONS)


class AccountStoreUnavailable(RuntimeError):
    """The account database cannot be used (I/O error, unknown schema)."""


class UsernameTaken(Exception):
    """The username is already registered (case-insensitively)."""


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


_USER_COLUMNS = (
    "id, username, email, role, is_active, email_verified_at, password_hash, "
    "requested_role, created_at"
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
                for statement in _MIGRATIONS[number].split(";"):
                    if statement.strip():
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
    ) -> AccountRecord:
        if role not in STORED_ROLES:
            raise ValueError("unsupported role")
        if requested_role is not None and requested_role not in REQUESTABLE_ROLES:
            raise ValueError("role cannot be requested")

        def op(conn: sqlite3.Connection) -> AccountRecord:
            # Never-verified accounts past their TTL (counted from creation,
            # fixed) give their names back once no code they were sent is
            # still usable. No verification code is issued after the TTL
            # (issue_code), so resends cannot keep a squatted account alive.
            now = self._now()
            conn.execute(
                "DELETE FROM users WHERE email_verified_at IS NULL AND created_at < ? "
                "AND NOT EXISTS (SELECT 1 FROM account_codes c WHERE c.user_id = users.id "
                "AND c.consumed_at IS NULL AND c.expires_at > ?)",
                (now - UNVERIFIED_ACCOUNT_TTL_SECONDS, now),
            )
            if conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone():
                raise UsernameTaken()
            if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
                raise EmailTaken()
            now = self._now()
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
                f"SELECT {_USER_COLUMNS} FROM users WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
            return _record(row)

        try:
            return self._run(op, create=True)
        except sqlite3.IntegrityError as exc:
            # Lost a race against a concurrent registration.
            message = str(exc).lower()
            if "email" in message:
                raise EmailTaken() from exc
            raise UsernameTaken() from exc

    def get_by_username(self, username: str) -> Optional[AccountRecord]:
        return self._run(
            lambda conn: _record(conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE username = ?", (username,)
            ).fetchone())
        )

    def get_by_email(self, email: str) -> Optional[AccountRecord]:
        return self._run(
            lambda conn: _record(conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE email = ?", (email,)
            ).fetchone())
        )

    def get_by_id(self, user_id: int) -> Optional[AccountRecord]:
        return self._run(lambda conn: self._fetch(conn, user_id))

    def list_users(self) -> list[AccountRecord]:
        return self._run(
            lambda conn: [
                _record(row) for row in conn.execute(
                    f"SELECT {_USER_COLUMNS} FROM users ORDER BY id"
                ).fetchall()
            ],
            default=[],
        )

    @staticmethod
    def _fetch(conn: sqlite3.Connection, user_id: int) -> Optional[AccountRecord]:
        return _record(conn.execute(
            f"SELECT {_USER_COLUMNS} FROM users WHERE id = ?", (user_id,)
        ).fetchone())

    def _update(
        self,
        user_id: int,
        assignments: str,
        params: tuple,
        *,
        protect_admin: bool = False,
        not_username: Optional[str] = None,
        require_pending: bool = False,
    ) -> Optional[AccountRecord]:
        """
        Apply a fixed ``SET`` clause (never caller-built SQL) to one user.

        The guards are part of the same ``UPDATE`` statement, so a check
        cannot be raced by a concurrent change (no read-then-write gap):
        ``protect_admin`` skips admin accounts, ``not_username`` skips the
        acting account, ``require_pending`` needs an open role request.
        Returns ``None`` when no row matched (missing or guarded).
        """
        where, guard_params = "id = ?", [user_id]
        if protect_admin:
            where += " AND role != 'admin'"
        if not_username is not None:
            where += " AND username != ?"
            guard_params.append(not_username)
        if require_pending:
            where += " AND requested_role IS NOT NULL"

        def op(conn: sqlite3.Connection) -> Optional[AccountRecord]:
            cur = conn.execute(
                f"UPDATE users SET {assignments}, updated_at = ? WHERE {where}",
                (*params, self._now(), *guard_params),
            )
            return self._fetch(conn, user_id) if cur.rowcount else None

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

    def clear_role_request(self, user_id: int, **guards) -> Optional[AccountRecord]:
        """Reject a pending role request; the role stays unchanged."""
        return self._update(
            user_id, "requested_role = NULL, role_requested_at = NULL", (), **guards
        )

    def set_active(self, user_id: int, active: bool, **guards) -> Optional[AccountRecord]:
        return self._update(user_id, "is_active = ?", (1 if active else 0,), **guards)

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
        *, last4: Optional[str],
    ) -> None:
        """Insert or replace the user's key; a new key starts unverified."""
        self._check_provider(provider)

        def op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT INTO provider_keys (user_id, provider, nonce, ciphertext, last4, "
                "status, checked_at, updated_at) VALUES (?, ?, ?, ?, ?, 'saved_unverified', "
                "NULL, ?) ON CONFLICT (user_id, provider) DO UPDATE SET "
                "nonce = excluded.nonce, ciphertext = excluded.ciphertext, "
                "last4 = excluded.last4, status = 'saved_unverified', checked_at = NULL, "
                "updated_at = excluded.updated_at",
                (user_id, provider, nonce, ciphertext, last4, self._now()),
            )

        self._run(op, create=True)

    def set_provider_key_status(self, user_id: int, provider: str, status: str) -> bool:
        self._check_provider(provider)
        if status not in PROVIDER_KEY_STATUSES:
            raise ValueError("unsupported key status")
        return bool(self._run(
            lambda conn: conn.execute(
                "UPDATE provider_keys SET status = ?, checked_at = ? "
                "WHERE user_id = ? AND provider = ?",
                (status, self._now(), user_id, provider),
            ).rowcount,
            default=0,
        ))

    def delete_provider_key(self, user_id: int, provider: str) -> bool:
        self._check_provider(provider)
        return bool(self._run(
            lambda conn: conn.execute(
                "DELETE FROM provider_keys WHERE user_id = ? AND provider = ?",
                (user_id, provider),
            ).rowcount,
            default=0,
        ))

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

        def op(conn: sqlite3.Connection) -> bool:
            now = self._now()
            sent_today = conn.execute(
                "SELECT COUNT(*) FROM account_codes WHERE user_id = ? AND purpose = ? "
                "AND created_at > ?",
                (user_id, purpose, now - _DAY_SECONDS),
            ).fetchone()[0]
            if sent_today >= MAX_CODES_PER_DAY:
                return False
            if purpose == PURPOSE_EMAIL_VERIFICATION:
                row = conn.execute(
                    "SELECT created_at, email_verified_at FROM users WHERE id = ?", (user_id,)
                ).fetchone()
                # Past the fixed TTL a never-verified account gets no new
                # code: it can only expire (and be registered again).
                if row is None or (
                    row[1] is None and row[0] < now - UNVERIFIED_ACCOUNT_TTL_SECONDS
                ):
                    return False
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
                (user_id, purpose, code_hash, now, now + ttl_seconds),
            )
            # Old codes are only history: keep the table small, but keep the
            # last day (the daily caps count it).
            conn.execute(
                "DELETE FROM account_codes WHERE created_at < ?", (now - 2 * _DAY_SECONDS,)
            )
            return True

        return bool(self._run(op, default=False))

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
