"""
Refresh-token revocation store (Phase 5a / 5b).

When a user logs out we must make their refresh token unusable even though it
has not yet expired. We do this with a *denylist* keyed by the token's ``jti``.
The same store makes refresh tokens *single-use*: ``/auth/refresh`` calls
:meth:`TokenDenylist.consume`, which atomically marks the presented ``jti`` as
used and reports whether this caller was the first to do so.

Three backends:

* :class:`RedisTokenDenylist` — shared, TTL'd entries. The recommended choice
  for a deployment spread over several hosts.
* :class:`SqliteTokenDenylist` — a SQLite file (next to the account
  database). Survives restarts and is shared by every worker on one host.
* :class:`InMemoryTokenDenylist` — a process-local dict, used only when there
  is neither Redis nor an account database (tests, API-key-only setups);
  revocations are lost on restart and not shared across workers.

:func:`build_token_denylist` picks Redis when ``redis_url`` is set *and* the
``redis`` package is importable, else SQLite when a path is given, else
in-memory.

Failure policy (see SECURITY.md):

* ``consume`` / ``is_revoked`` — **fail closed**. If Redis is unreachable,
  ``consume`` raises :class:`TokenStoreUnavailable` (the refresh endpoint
  answers 503 and issues nothing) and ``is_revoked`` reports ``True``. A
  revoked or already-rotated token must never be honoured just because the
  store blipped. Login itself does not touch the store and keeps working.
* ``revoke`` (logout) — best effort; failures are logged, the cookies are
  still cleared.

Guarantees and limits:

* Redis: ``SET NX EX`` is a single atomic command, so exactly one concurrent
  refresh per token succeeds across *all* workers sharing that Redis.
* In-memory: atomic within one process only. With several workers and no
  Redis, the same refresh token could be rotated once per worker, and
  revocations are lost on restart. Use Redis for multi-worker deployments.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Callable, Optional, Protocol, Union

from ....utils.fileio import private_dir

log = logging.getLogger("ioc_enricher.web.auth")


def family_key(family: str) -> str:
    """Denylist key that ends a whole token family (one login and all of its
    rotations). jtis are bare hex, so the prefix never collides."""
    return f"fam:{family}"


class TokenStoreUnavailable(Exception):
    """The revocation backend could not answer; callers must fail closed."""


class TokenDenylist(Protocol):
    """Interface for refresh-token revocation backends."""

    def revoke(self, jti: str, ttl_seconds: int) -> None:
        """Mark *jti* as revoked for at least *ttl_seconds*."""

    def consume(self, jti: str, ttl_seconds: int) -> bool:
        """
        Atomically mark *jti* as used. Return ``True`` only for the first
        caller; ``False`` if it was already used or revoked. Raises
        :class:`TokenStoreUnavailable` if the backend cannot answer.
        """

    def is_revoked(self, jti: str) -> bool:
        """Return ``True`` iff *jti* was revoked and the entry is still live."""

    def backend_name(self) -> str:
        """Human-readable backend identifier (for diagnostics, no secrets)."""


class InMemoryTokenDenylist:
    """Process-local revocation list. Not shared across workers."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # jti -> unix expiry timestamp
        self._revoked: dict[str, float] = {}

    def revoke(self, jti: str, ttl_seconds: int) -> None:
        if not jti:
            return
        with self._lock:
            self._revoked[jti] = time.time() + max(1, ttl_seconds)
            self._evict_expired_locked()

    def consume(self, jti: str, ttl_seconds: int) -> bool:
        if not jti:
            return False
        with self._lock:
            if self._is_revoked_locked(jti):
                return False
            self._revoked[jti] = time.time() + max(1, ttl_seconds)
            self._evict_expired_locked()
            return True

    def is_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        with self._lock:
            return self._is_revoked_locked(jti)

    def _is_revoked_locked(self, jti: str) -> bool:
        expiry = self._revoked.get(jti)
        if expiry is None:
            return False
        if expiry < time.time():
            self._revoked.pop(jti, None)
            return False
        return True

    def _evict_expired_locked(self) -> None:
        now = time.time()
        stale = [k for k, exp in self._revoked.items() if exp < now]
        for k in stale:
            self._revoked.pop(k, None)

    def backend_name(self) -> str:
        return "in-memory"


class RedisTokenDenylist:
    """Redis-backed revocation list with native key TTLs."""

    _KEY_PREFIX = "ioc:revoked_jti:"

    def __init__(self, client) -> None:
        self._client = client

    def revoke(self, jti: str, ttl_seconds: int) -> None:
        if not jti:
            return
        try:
            self._client.setex(
                self._KEY_PREFIX + jti, max(1, ttl_seconds), "1"
            )
        except Exception:  # noqa: BLE001
            # Logout still clears the cookie; a failed server-side revoke is
            # logged but not fatal.
            log.warning("redis-revoke-failed (jti suppressed)")

    def consume(self, jti: str, ttl_seconds: int) -> bool:
        if not jti:
            return False
        try:
            # SET NX EX is atomic: exactly one caller creates the key.
            created = self._client.set(
                self._KEY_PREFIX + jti, "1", nx=True, ex=max(1, ttl_seconds)
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("redis-consume-failed; failing closed")
            raise TokenStoreUnavailable("revocation store unavailable") from exc
        return bool(created)

    def is_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        try:
            return self._client.exists(self._KEY_PREFIX + jti) == 1
        except Exception:  # noqa: BLE001
            # Fail closed: an unanswerable revocation check must not let a
            # possibly-revoked token through.
            log.warning("redis-revocation-check-failed; failing closed")
            return True

    def backend_name(self) -> str:
        return "redis"


class SqliteTokenDenylist:
    """
    Revocation list in a SQLite file: survives restarts and is shared by
    every process on the host (the file lock makes ``consume`` atomic across
    workers). The fallback when Redis is not configured.

    Same failure policy as Redis: ``consume`` raises and ``is_revoked``
    answers ``True`` when the database cannot be used; ``revoke`` logs.
    Reads never create the file. Only jtis are stored (no token, no user).
    """

    _SCHEMA = (
        "CREATE TABLE IF NOT EXISTS revoked_tokens ("
        "jti TEXT PRIMARY KEY, expires_at REAL NOT NULL)"
    )

    def __init__(
        self,
        path: Union[str, Path],
        *,
        clock: Callable[[], float] = time.time,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.path = Path(path)
        self._clock = clock
        self._timeout = timeout_seconds
        # The table exists once any connection created it: reads then skip
        # the CREATE (is_revoked runs on every authenticated request).
        self._schema_ready = False

    def _connect(self) -> sqlite3.Connection:
        if not self.path.exists():
            private_dir(self.path.parent)
        conn = sqlite3.connect(self.path, timeout=self._timeout, isolation_level=None)
        try:
            conn.execute(self._SCHEMA)
        except BaseException:
            conn.close()
            raise
        self._schema_ready = True
        return conn

    def _write(self, jti: str, ttl_seconds: int, *, only_if_new: bool) -> bool:
        now = self._clock()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?", (now,))
                verb = "INSERT OR IGNORE" if only_if_new else "INSERT OR REPLACE"
                cur = conn.execute(
                    f"{verb} INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
                    (jti, now + max(1, ttl_seconds)),
                )
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
            return cur.rowcount == 1
        finally:
            conn.close()

    def revoke(self, jti: str, ttl_seconds: int) -> None:
        if not jti:
            return
        try:
            self._write(jti, ttl_seconds, only_if_new=False)
        except (OSError, sqlite3.Error):
            # Logout still clears the cookie; logged, not fatal.
            log.warning("sqlite-revoke-failed (jti suppressed)")

    def consume(self, jti: str, ttl_seconds: int) -> bool:
        if not jti:
            return False
        try:
            return self._write(jti, ttl_seconds, only_if_new=True)
        except (OSError, sqlite3.Error) as exc:
            log.warning("sqlite-consume-failed; failing closed")
            raise TokenStoreUnavailable("revocation store unavailable") from exc

    def is_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        if not self.path.exists():
            return False
        try:
            conn = sqlite3.connect(self.path, timeout=self._timeout)
            try:
                if not self._schema_ready:
                    conn.execute(self._SCHEMA)
                    self._schema_ready = True
                row = conn.execute(
                    "SELECT 1 FROM revoked_tokens WHERE jti = ? AND expires_at >= ?",
                    (jti, self._clock()),
                ).fetchone()
            finally:
                conn.close()
        except (OSError, sqlite3.Error):
            log.warning("sqlite-revocation-check-failed; failing closed")
            return True
        return row is not None

    def backend_name(self) -> str:
        return "sqlite"


def build_token_denylist(
    redis_url: Optional[str], sqlite_path: Optional[Union[str, Path]] = None
) -> TokenDenylist:
    """
    Construct the best available denylist backend.

    Redis when configured; otherwise a SQLite file at *sqlite_path* (survives
    restarts, shared by local workers); otherwise in-memory. Falls back (with
    a warning) when the ``redis`` package is unavailable.
    """
    if not redis_url:
        if sqlite_path:
            return SqliteTokenDenylist(sqlite_path)
        return InMemoryTokenDenylist()
    try:
        import redis  # type: ignore

        client = redis.Redis.from_url(
            redis_url, socket_timeout=2, socket_connect_timeout=2
        )
        return RedisTokenDenylist(client)
    except Exception:  # noqa: BLE001
        if sqlite_path:
            log.warning(
                "redis package unavailable or misconfigured; "
                "falling back to the SQLite token denylist"
            )
            return SqliteTokenDenylist(sqlite_path)
        log.warning(
            "redis package unavailable or misconfigured; "
            "falling back to in-memory token denylist"
        )
        return InMemoryTokenDenylist()
