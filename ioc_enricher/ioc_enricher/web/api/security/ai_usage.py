"""
Daily rights for AI comments, and the system administrator's AI settings.

A right is reserved before the AI service is called. It is given back when
the service did no work (its limit, a refused key, no answer, an error of our
own before the call); an answer that cannot be used was paid for and keeps it.
It goes back to the day it was taken from, and only once — the
reservation row (``ai_comment_requests``) is deleted in the same transaction,
and without that row nothing is returned. The row also keeps a second request
for the same report from starting another call.

Every method is one short transaction; none is open while the AI service is
called. Days are UTC days. Nothing here stores or logs a key, an IOC or the
text of a comment.
"""
from __future__ import annotations

import dataclasses
import sqlite3
from dataclasses import dataclass
from typing import Literal, Optional, Tuple, Union

from .account_store import AccountStore, AuditEntry, next_utc_midnight, utc_day

DEFAULT_USER_DAILY = 10
DEFAULT_SERVER_DAILY = 40
USER_DAILY_MAX = 100
SERVER_DAILY_MAX = 1000

_ENABLED, _USER, _SERVER, _LAST = (
    "ai_enabled", "ai_user_daily_limit", "ai_server_daily_limit", "ai_last_call",
)

#: How the last call of the AI service ended.
CallResult = Literal["ok", "rate_limited", "key_rejected", "unreachable", "bad_answer"]
#: Why no right was reserved.
Refusal = Literal["disabled", "user_limit", "server_limit", "in_progress", "not_allowed"]


class LimitOrderError(ValueError):
    """The limit per user would exceed the server's."""


@dataclass(frozen=True)
class AiSettings:
    enabled: bool = True
    user_daily: int = DEFAULT_USER_DAILY
    server_daily: int = DEFAULT_SERVER_DAILY


@dataclass(frozen=True)
class AiQuota:
    """An account's rights for the current UTC day."""

    enabled: bool
    limit: int
    used: int
    resets_at: int

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.used)


@dataclass(frozen=True)
class Reservation:
    report_id: str
    user_id: int
    day: str
    started_ms: int


@dataclass(frozen=True)
class AiOverview:
    settings: AiSettings
    comments: int
    prompt_tokens: int
    completion_tokens: int
    last_result: Optional[str]
    last_at: Optional[int]
    resets_at: int


def _settings(conn: sqlite3.Connection) -> AiSettings:
    rows = dict(conn.execute(
        "SELECT key, value FROM app_settings WHERE key IN (?, ?, ?)", (_ENABLED, _USER, _SERVER)
    ))

    def number(key: str, default: int, most: int) -> int:
        try:
            return min(max(int(rows[key]), 1), most)
        except (KeyError, ValueError):
            return default

    return AiSettings(
        rows.get(_ENABLED, "on") == "on",
        number(_USER, DEFAULT_USER_DAILY, USER_DAILY_MAX),
        number(_SERVER, DEFAULT_SERVER_DAILY, SERVER_DAILY_MAX),
    )


def _put(conn: sqlite3.Connection, key: str, value: str, now: int) -> None:
    conn.execute(
        "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) "
        "DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        (key, value, now),
    )


def _used(conn: sqlite3.Connection, user_id: int, day: str) -> int:
    row = conn.execute(
        "SELECT comments FROM ai_usage WHERE user_id = ? AND day = ?", (user_id, day)
    ).fetchone()
    return row[0] if row else 0


def _release(conn: sqlite3.Connection, r: Reservation, *, refund: bool) -> bool:
    """End a reservation; ``False`` when it had already ended."""
    if not conn.execute(
        "DELETE FROM ai_comment_requests WHERE report_id = ? AND user_id = ? AND started_at = ?",
        (r.report_id, r.user_id, r.started_ms),
    ).rowcount:
        return False
    if refund:
        conn.execute(
            "UPDATE ai_usage SET comments = MAX(0, comments - 1) WHERE user_id = ? AND day = ?",
            (r.user_id, r.day),
        )
        conn.execute(
            "UPDATE ai_usage_total SET comments = MAX(0, comments - 1) WHERE day = ?", (r.day,)
        )
    return True


class AiUsageStore:
    """The AI tables of an :class:`AccountStore`. *stale_seconds* must be
    longer than any call can take: older reservations were left behind by a
    process that ended, and are given back."""

    def __init__(self, accounts: AccountStore, *, stale_seconds: float = 900.0) -> None:
        self._accounts = accounts
        self._stale_ms = int(stale_seconds * 1000)

    def _now(self) -> float:
        return self._accounts._clock()

    def _sweep(self, conn: sqlite3.Connection, now: float) -> None:
        for row in conn.execute(
            "SELECT report_id, user_id, day, started_at FROM ai_comment_requests "
            "WHERE started_at < ?", (int(now * 1000) - self._stale_ms,)
        ).fetchall():
            _release(conn, Reservation(*row), refund=True)

    def settings(self) -> AiSettings:
        return self._accounts._run(_settings, default=AiSettings())

    def quota(self, user_id: int) -> AiQuota:
        now = self._now()

        def op(conn: sqlite3.Connection) -> AiQuota:
            self._sweep(conn, now)
            settings = _settings(conn)
            return AiQuota(
                settings.enabled, settings.user_daily, _used(conn, user_id, utc_day(now)),
                next_utc_midnight(now),
            )

        return self._accounts._run(
            op, default=AiQuota(True, DEFAULT_USER_DAILY, 0, next_utc_midnight(now))
        )

    def reserve(self, report_id: str, user_id: int) -> Union[Reservation, Refusal]:
        """Take one right of the account and of the server, or say why not."""

        def op(conn: sqlite3.Connection) -> Union[Reservation, Refusal]:
            now = self._now()
            self._sweep(conn, now)
            settings, day = _settings(conn), utc_day(now)
            if not conn.execute(
                "SELECT 1 FROM users WHERE id = ? AND role != 'admin' AND is_active = 1", (user_id,)
            ).fetchone():
                return "not_allowed"
            if not settings.enabled:
                return "disabled"
            if conn.execute(
                "SELECT 1 FROM ai_comment_requests WHERE report_id = ?", (report_id,)
            ).fetchone():
                return "in_progress"
            if _used(conn, user_id, day) >= settings.user_daily:
                return "user_limit"
            total = conn.execute(
                "SELECT comments FROM ai_usage_total WHERE day = ?", (day,)
            ).fetchone()
            if total and total[0] >= settings.server_daily:
                return "server_limit"
            reservation = Reservation(report_id, user_id, day, int(now * 1000))
            conn.execute(
                "INSERT INTO ai_comment_requests (report_id, user_id, day, started_at) "
                "VALUES (?, ?, ?, ?)", dataclasses.astuple(reservation),
            )
            conn.execute(
                "INSERT INTO ai_usage (user_id, day, comments) VALUES (?, ?, 1) "
                "ON CONFLICT (user_id, day) DO UPDATE SET comments = comments + 1", (user_id, day),
            )
            conn.execute(
                "INSERT INTO ai_usage_total (day, comments) VALUES (?, 1) "
                "ON CONFLICT (day) DO UPDATE SET comments = comments + 1", (day,),
            )
            return reservation

        return self._accounts._run(op, default="not_allowed")

    def finish(
        self, reservation: Reservation, result: CallResult, *,
        spent: bool = False, prompt_tokens: int = 0, completion_tokens: int = 0,
    ) -> None:
        """Note how the call ended. The right goes back unless the comment was
        written or the service answered (*spent*)."""

        def op(conn: sqlite3.Connection) -> None:
            _release(conn, reservation, refund=result != "ok" and not spent)
            conn.execute(
                "INSERT INTO ai_usage_total (day, prompt_tokens, completion_tokens) "
                "VALUES (?, ?, ?) ON CONFLICT (day) DO UPDATE SET "
                "prompt_tokens = prompt_tokens + excluded.prompt_tokens, "
                "completion_tokens = completion_tokens + excluded.completion_tokens",
                (reservation.day, max(0, prompt_tokens), max(0, completion_tokens)),
            )
            _put(conn, _LAST, result, int(self._now()))

        self._accounts._run(op)

    def overview(self) -> AiOverview:
        now = self._now()

        def op(conn: sqlite3.Connection) -> AiOverview:
            self._sweep(conn, now)
            today: Tuple = conn.execute(
                "SELECT comments, prompt_tokens, completion_tokens FROM ai_usage_total "
                "WHERE day = ?", (utc_day(now),)
            ).fetchone() or (0, 0, 0)
            last = conn.execute(
                "SELECT value, updated_at FROM app_settings WHERE key = ?", (_LAST,)
            ).fetchone() or (None, None)
            return AiOverview(_settings(conn), *today, *last, next_utc_midnight(now))

        return self._accounts._run(
            op, default=AiOverview(AiSettings(), 0, 0, 0, None, None, next_utc_midnight(now))
        )

    def update(
        self, *, enabled: Optional[bool], user_daily: Optional[int], server_daily: Optional[int],
        audit: AuditEntry,
    ) -> bool:
        """Change the given settings (None: as it is) and record what changed;
        ``False`` when nothing did. Raises :class:`LimitOrderError`."""

        def op(conn: sqlite3.Connection) -> bool:
            old, now = _settings(conn), int(self._now())
            new = AiSettings(
                old.enabled if enabled is None else enabled,
                old.user_daily if user_daily is None else user_daily,
                old.server_daily if server_daily is None else server_daily,
            )
            if new.user_daily > new.server_daily:
                raise LimitOrderError()
            changes = []
            for key, name, before, after in (
                (_ENABLED, "enabled", "on" if old.enabled else "off", "on" if new.enabled else "off"),
                (_USER, "user", str(old.user_daily), str(new.user_daily)),
                (_SERVER, "server", str(old.server_daily), str(new.server_daily)),
            ):
                if before != after:
                    _put(conn, key, after, now)
                    changes.append(f"{name}={before}->{after}")
            if changes:
                self._accounts._write_audit(
                    conn, dataclasses.replace(audit, detail=" ".join(changes)), None, now
                )
            return bool(changes)

        return bool(self._accounts._run(op, create=True))
