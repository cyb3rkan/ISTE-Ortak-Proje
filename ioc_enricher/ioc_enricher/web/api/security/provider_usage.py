"""
How much of their provider quotas users have used with their own keys.

Two sources: our count of the requests really sent (``provider_usage_daily``)
and, where the provider states it, the key's quota (``provider_quota``).
Every write names the stored key it is about by its encryption nonce and does
nothing when that key is gone, so what an old key used never lands on its
replacement. No IOC, key or part of a key is stored here.
"""
from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from typing import Dict, List, Literal, Mapping, Optional

from ....providers.usage import QuotaReading, UsageMeter
from .account_store import PROVIDER_IDS, AccountStore, next_utc_midnight, utc_day

#: Requests a free VirusTotal key may send per UTC day, and a CrowdSec key per
#: month (taken as the UTC calendar month: CrowdSec does not say).
VIRUSTOTAL_PER_DAY = 500
CROWDSEC_PER_MONTH = 120

#: A provider is asked for its quota at most this often, failures included.
REFRESH_SECONDS = 600

_KEY_IS_STORED = (
    "EXISTS (SELECT 1 FROM provider_keys WHERE user_id = ? AND provider = ? AND nonce = ?)"
)
#: Two reset times closer than this belong to the same quota window.
_SAME_WINDOW_SECONDS = 3600

Period = Literal["day", "month", "credits"]
Source = Literal["provider", "counted"]


@dataclass(frozen=True)
class ProviderUsage:
    """One provider's row; None: not known (never 0)."""

    provider: str
    key_configured: bool
    period: Period
    used: Optional[int] = None
    limit: Optional[int] = None
    remaining: Optional[int] = None
    resets_at: Optional[int] = None
    source: Optional[Source] = None
    measured_at: Optional[int] = None
    requests_today: int = 0
    attempted_at: Optional[int] = None


@dataclass(frozen=True)
class RequestCounts:
    provider: str
    today: int
    this_month: int


def _next_month(at: float) -> int:
    now = time.gmtime(at)
    year, month = (now.tm_year + 1, 1) if now.tm_mon == 12 else (now.tm_year, now.tm_mon + 1)
    day = next_utc_midnight(at)
    while time.gmtime(day)[:2] != (year, month):
        day = next_utc_midnight(day)
    return day


def _counts(conn: sqlite3.Connection, user_id: int, now: float) -> Dict[str, RequestCounts]:
    today = utc_day(now)
    rows = {
        row[0]: row for row in conn.execute(
            "SELECT provider, SUM(CASE WHEN day = ? THEN requests ELSE 0 END), SUM(requests) "
            "FROM provider_usage_daily WHERE user_id = ? AND day >= ? GROUP BY provider",
            (today, user_id, today[:8] + "01"),
        )
    }
    return {p: RequestCounts(p, *(rows[p][1:] if p in rows else (0, 0))) for p in PROVIDER_IDS}


def _usage(
    provider: str, counts: RequestCounts, quota: Optional[sqlite3.Row], now: float
) -> ProviderUsage:
    """What to show for a provider whose key is stored."""
    limit, used, remaining, resets_at, measured_at, attempted_at = quota or (None,) * 6
    measured = QuotaReading(limit, used, remaining, resets_at)
    midnight = next_utc_midnight(now)
    today = {"provider": provider, "key_configured": True, "requests_today": counts.today,
             "attempted_at": attempted_at}

    def counted(period: Period, used: int, limit: Optional[int], resets_at: int) -> ProviderUsage:
        return ProviderUsage(
            **today, period=period, used=used, limit=limit,
            remaining=None if limit is None else max(0, limit - used),
            resets_at=resets_at, source="counted",
        )

    def stated(period: Period) -> ProviderUsage:
        return ProviderUsage(
            **today, period=period, used=measured.used, limit=measured.limit,
            remaining=measured.remaining, resets_at=measured.resets_at,
            source="provider", measured_at=measured_at,
        )

    if provider == "zerobounce":
        return ProviderUsage(**today, period="credits") if measured_at is None else stated("credits")
    if provider == "crowdsec":
        return counted("month", counts.this_month, CROWDSEC_PER_MONTH, _next_month(now))
    if (
        provider in ("virustotal", "abuseipdb") and measured_at is not None
        and measured.resets_at is not None and now < measured.resets_at
    ):
        return stated("day")
    return counted(
        "day", counts.today, VIRUSTOTAL_PER_DAY if provider == "virustotal" else None, midnight
    )


class ProviderUsageStore:
    """The usage tables of an :class:`AccountStore`."""

    def __init__(self, accounts: AccountStore) -> None:
        self._accounts = accounts

    def _now(self) -> float:
        return self._accounts._clock()

    def meter(self, user_id: int, versions: Mapping[str, bytes]) -> UsageMeter:
        """A meter for requests sent with this account's keys; *versions* maps
        provider ids to the nonce of the stored key (read when it is stored)."""
        return UsageMeter(
            lambda sent, readings: self.record(user_id, versions, sent, readings)
        )

    def record(
        self, user_id: int, versions: Mapping[str, bytes], sent: Mapping[str, int],
        readings: Mapping[str, QuotaReading],
    ) -> None:
        """Add up requests and keep quota readings, in one transaction."""

        def op(conn: sqlite3.Connection) -> None:
            now = self._now()
            for provider, requests in sent.items():
                if provider in versions:
                    conn.execute(
                        "INSERT INTO provider_usage_daily (user_id, provider, day, requests) "  # nosec B608  # constant _KEY_IS_STORED
                        f"SELECT ?, ?, ?, ? WHERE {_KEY_IS_STORED} "
                        "ON CONFLICT (user_id, provider, day) "
                        "DO UPDATE SET requests = requests + excluded.requests",
                        (user_id, provider, utc_day(now), requests,
                         user_id, provider, versions[provider]),
                    )
                    if provider == "virustotal":
                        # Read only on a refresh: carried on with our own count
                        # until the next one, or until its day ends.
                        conn.execute(
                            "UPDATE provider_quota SET used = used + ?, "  # nosec B608  # constant _KEY_IS_STORED
                            "remaining = MAX(0, remaining - ?) WHERE user_id = ? AND provider = ? "
                            f"AND measured_at IS NOT NULL AND resets_at > ? AND {_KEY_IS_STORED}",
                            (requests, requests, user_id, provider, now,
                             user_id, provider, versions[provider]),
                        )
            for provider, reading in readings.items():
                if provider in versions:
                    self._keep(conn, user_id, provider, versions[provider], reading, int(now))

        self._accounts._run(op)

    @staticmethod
    def _keep(
        conn: sqlite3.Connection, user_id: int, provider: str, nonce: bytes,
        reading: QuotaReading, now: int, *, lowest: bool = True,
    ) -> bool:
        """Store *reading*. With *lowest*, an answer that arrives late (more
        left in the same window, or an older window) changes nothing."""
        old = conn.execute(
            "SELECT quota_limit, remaining, resets_at FROM provider_quota "
            "WHERE user_id = ? AND provider = ?", (user_id, provider),
        ).fetchone()
        if lowest and old is not None and None not in (*old, reading.remaining, reading.resets_at):
            window = reading.resets_at - old[2]  # type: ignore[operator]
            if window < -_SAME_WINDOW_SECONDS or (
                abs(window) <= _SAME_WINDOW_SECONDS and reading.limit == old[0]
                and reading.remaining > old[1]  # type: ignore[operator]
            ):
                return False
        return bool(conn.execute(
            "INSERT INTO provider_quota (user_id, provider, quota_limit, used, remaining, "  # nosec B608  # constant _KEY_IS_STORED
            f"resets_at, measured_at) SELECT ?, ?, ?, ?, ?, ?, ? WHERE {_KEY_IS_STORED} "
            "ON CONFLICT (user_id, provider) DO UPDATE SET quota_limit = excluded.quota_limit, "
            "used = excluded.used, remaining = excluded.remaining, "
            "resets_at = excluded.resets_at, measured_at = excluded.measured_at",
            (user_id, provider, reading.limit, reading.used, reading.remaining,
             reading.resets_at, now, user_id, provider, nonce),
        ).rowcount)

    def save_quota(self, user_id: int, provider: str, nonce: bytes, reading: QuotaReading) -> bool:
        """Store an answer to a refresh; ``False`` when the key has changed."""
        return bool(self._accounts._run(
            lambda conn: self._keep(
                conn, user_id, provider, nonce, reading, int(self._now()), lowest=False
            ), default=False,
        ))

    def claim_refresh(self, user_id: int, provider: str, nonce: bytes) -> bool:
        """Take the right to ask the provider now; ``False`` while the last
        attempt is younger than :data:`REFRESH_SECONDS`, or the key changed."""

        def op(conn: sqlite3.Connection) -> bool:
            now = int(self._now())
            return bool(conn.execute(
                "INSERT INTO provider_quota (user_id, provider, attempted_at) "  # nosec B608  # constant _KEY_IS_STORED
                f"SELECT ?, ?, ? WHERE {_KEY_IS_STORED} "
                "ON CONFLICT (user_id, provider) DO UPDATE SET attempted_at = excluded.attempted_at "
                "WHERE provider_quota.attempted_at IS NULL OR provider_quota.attempted_at <= ?",
                (user_id, provider, now, user_id, provider, nonce, now - REFRESH_SECONDS),
            ).rowcount)

        return bool(self._accounts._run(op, default=False))

    def usage(self, user_id: int) -> List[ProviderUsage]:
        """Every provider's row, from the database only."""
        now = self._now()

        def op(conn: sqlite3.Connection) -> List[ProviderUsage]:
            stored = {r[0] for r in conn.execute(
                "SELECT provider FROM provider_keys WHERE user_id = ?", (user_id,)
            )}
            quotas = {r[0]: r[1:] for r in conn.execute(
                "SELECT provider, quota_limit, used, remaining, resets_at, measured_at, "
                "attempted_at FROM provider_quota WHERE user_id = ?", (user_id,)
            )}
            counts = _counts(conn, user_id, now)
            return [
                _usage(p, counts[p], quotas.get(p), now) if p in stored else _no_key(p)
                for p in PROVIDER_IDS
            ]

        return self._accounts._run(op, default=[_no_key(p) for p in PROVIDER_IDS])

    def counts(self, user_id: int) -> List[RequestCounts]:
        now = self._now()
        return self._accounts._run(
            lambda conn: list(_counts(conn, user_id, now).values()),
            default=[RequestCounts(p, 0, 0) for p in PROVIDER_IDS],
        )


def _no_key(provider: str) -> ProviderUsage:
    period: Period = {"crowdsec": "month", "zerobounce": "credits"}.get(provider, "day")  # type: ignore[assignment]
    return ProviderUsage(provider, False, period)
