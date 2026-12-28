"""
Token-bucket rate limiter with per-provider configuration.

Each provider *credential* (API key) gets its own bucket, shared by every
thread: provider quotas and HTTP 429 pauses belong to a key, so one user's
exhausted key never pauses the provider for another user's key (or the
server's). A bucket is identified by the provider name and
:func:`credential_id` — a keyed digest; the limiter never sees a key. A call
without a credential uses one provider-wide bucket. A caller reserves
its token under the bucket lock and then waits, outside the lock, for that
token's turn, so concurrent callers queue up one token each instead of all
slipping through after a single sleep. Waiting is bounded: ``wait()`` never
sleeps longer than its budget and answers False instead, so a worker is never
pinned for a whole quota window.

What the limits represent
    A per-minute pacing budget per key in this process, not the provider's
    subscription quota. VirusTotal's 4/min is the rate of its public (free)
    API, enforced as at most 4 requests in *any* 60 seconds; the other providers' 60/min with a burst of 10 are project defaults.
    Daily or weekly quotas depend on the subscription and are not modelled
    here: when one runs out the provider answers HTTP 429, and ``backoff()``
    pauses that key's bucket for its ``Retry-After`` (bounded) or 60 seconds.
    VirusTotal gives the minute and the daily quota the same error, so
    ``quota_backoff()`` infers the daily one: the first request after such a
    pause was refused for quota too. ``exhaust()`` is for a monthly quota.
    ``PROVIDER_RATE_LIMITS`` overrides the pacing, for example
    ``"VirusTotal=500:10;CrowdSec=30:5"``.

Memory
    A bucket back at full capacity and not paused is indistinguishable from
    a new one, so such buckets are dropped (at most every
    :data:`BUCKET_SWEEP_SECONDS`); ``max_buckets`` caps the rest, dropping
    the least recently used.

Usage:
    from ioc_enricher.utils.rate_limiter import RateLimiter, credential_id

    limiter = RateLimiter()
    cred = credential_id(api_key)
    if limiter.wait("VirusTotal", credential=cred):  # False: no slot within the budget
        ...                                          # send the request
    limiter.backoff("AbuseIPDB", 120, credential=cred)  # after HTTP 429, Retry-After: 120
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable, Deque, Dict, Mapping, Optional, Tuple

from .config import Config
from .logger import get_logger

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Per-provider defaults  (requests per minute, burst cap)
# ---------------------------------------------------------------------------

_PROVIDER_LIMITS: Dict[str, Tuple[int, int]] = {
    # (requests_per_minute, burst_cap)
    "VirusTotal": (4, 4),       # Free tier: 4 req/min
    "AbuseIPDB": (60, 10),
    "Shodan": (60, 10),
    "AlienVault OTX": (60, 10),
    "CrowdSec": (60, 10),       # its quota is monthly: see exhaust()
    "ZeroBounce": (60, 10),
    "_default": (30, 5),
}

#: Pause after HTTP 429 without a usable ``Retry-After``.
DEFAULT_BACKOFF_SECONDS = 60.0
#: Bounds of one 429 pause, whatever ``Retry-After`` asks for.
MIN_BACKOFF_SECONDS = 1.0
MAX_BACKOFF_SECONDS = 3600.0

#: Providers whose per-minute limit holds for *any* 60 seconds: a token bucket
#: alone lets its burst and the refill through in the same minute.
_WINDOWED_PROVIDERS = frozenset({"VirusTotal"})
#: One second over a minute, so network jitter cannot squeeze a request in.
WINDOW_SECONDS = 61.0
#: An inferred daily quota is probed this often, and right after 00:00 UTC.
DAILY_PROBE_SECONDS = 3600.0
_DAY_SECONDS = 86_400.0
_MIDNIGHT_MARGIN_SECONDS = 5.0
#: How long a probe without an answer holds others back.
_PROBE_SECONDS = 60.0
#: How long a key whose monthly quota ran out is left alone before one request
#: may test it again.
MONTHLY_PROBE_SECONDS = 3600.0
#: How long after its pause a quota refusal still counts as the previous one.
_QUOTA_MEMORY_SECONDS = 7200.0

_MAX_RPM = 100_000
_MAX_BURST = 10_000

#: Idle buckets are looked for at most this often.
BUCKET_SWEEP_SECONDS = 300.0
#: Default cap on buckets kept at once (one per provider key in use).
DEFAULT_MAX_BUCKETS = 10_000

# Per-process key of :func:`credential_id`: buckets live in memory only, so
# the digest never needs to be stable across restarts.
_CREDENTIAL_ID_KEY = secrets.token_bytes(32)


def credential_id(api_key: Optional[str]) -> Optional[str]:
    """
    The bucket identity of *api_key*: a keyed HMAC-SHA256 digest (hex),
    never the key. ``None`` for an empty key (the provider-wide bucket).
    """
    if not api_key:
        return None
    return hmac.new(_CREDENTIAL_ID_KEY, api_key.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def parse_limits(spec: str) -> Dict[str, Tuple[int, int]]:
    """
    Parse ``"Name=requests_per_minute[:burst];..."``.

    Entries that do not parse, or ask for zero or absurd values, are skipped;
    the burst defaults to ``min(requests_per_minute, 10)``.
    """
    limits: Dict[str, Tuple[int, int]] = {}
    for entry in (spec or "").split(";"):
        name, sep, value = entry.partition("=")
        name = name.strip()
        rpm_text, _, burst_text = value.strip().partition(":")
        try:
            rpm = int(rpm_text)
            burst = int(burst_text) if burst_text else min(rpm, 10)
        except ValueError:
            rpm = burst = 0
        if sep and name and 0 < rpm <= _MAX_RPM and 0 < burst <= _MAX_BURST:
            limits[name] = (rpm, burst)
        elif entry.strip():
            log.warning("Ignoring invalid PROVIDER_RATE_LIMITS entry: %r", entry.strip())
    return limits


def retry_after_seconds(value: object, now: Optional[datetime] = None) -> Optional[float]:
    """
    Seconds requested by a ``Retry-After`` header value: delta-seconds or an
    HTTP-date. ``None`` when absent or unparsable; a date in the past gives 0.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.isascii() and text.isdigit():
        return float(int(text))
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    return max(0.0, (when - current).total_seconds())


@dataclass
class _Bucket:
    """Token-bucket state for one provider; every field is guarded by ``lock``."""

    capacity: float
    refill_rate: float              # tokens per second
    tokens: float
    updated: float                  # clock reading of the last refill
    paused_until: float = 0.0       # no request before this clock reading (HTTP 429)
    window_limit: Optional[int] = None  # most requests in any WINDOW_SECONDS
    sent: Deque[float] = field(default_factory=deque)  # send times in the window
    quota_strikes: int = 0          # 1: minute limit, 2+: the daily quota (inferred)
    probe_until: float = 0.0        # one request is testing the quota until then
    exhausted_until: float = 0.0    # a monthly quota is taken to be used up until then
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _refill(self, now: float) -> None:
        self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.refill_rate)
        self.updated = now

    def reserve(self, now: float, max_wait: float) -> Optional[float]:
        """
        Take the next token and return how long to wait before using it, or
        ``None`` (nothing taken) when that is longer than *max_wait*. Tokens
        may go negative: each waiting caller holds its own future token.
        """
        with self.lock:
            self._refill(now)
            delay = self._delay(now, 1)
            if delay > max_wait:
                return None
            self.tokens -= 1.0
            if self.window_limit is not None:
                self.sent.append(now + delay)
            if self.quota_strikes:
                self.probe_until = now + delay + _PROBE_SECONDS
            return delay

    def _delay(self, now: float, slots: int) -> float:
        """Seconds until *slots* requests may be sent (caller holds ``lock``)."""
        need = min(float(slots), self.capacity)
        delay = max(
            (need - self.tokens) / self.refill_rate if self.tokens < need else 0.0,
            self.paused_until - now, 0.0,
        )
        if self.window_limit is not None:
            while self.sent and self.sent[0] <= now - WINDOW_SECONDS:
                self.sent.popleft()
            missing = len(self.sent) + min(slots, self.window_limit) - self.window_limit
            if missing > 0:
                delay = max(delay, self.sent[missing - 1] + WINDOW_SECONDS - now)
        if self.quota_strikes:
            delay = max(delay, self.probe_until - now)
        return delay

    def peek(self, now: float, slots: int) -> Tuple[float, bool]:
        """``(seconds until slots are free, daily quota used up)``; takes nothing."""
        with self.lock:
            self._refill(now)
            return self._delay(now, slots), self.quota_strikes > 1

    def quota_refused(self, now: float, minute_pause: float, daily_pause: float) -> float:
        """A quota refusal: a pause, longer when the last one did not help."""
        with self.lock:
            self._refill(now)
            if self.quota_strikes and now < self.paused_until:
                return self.paused_until - now  # sent before the pause began
            if now > self.paused_until + _QUOTA_MEMORY_SECONDS:
                self.quota_strikes = 0
            self.quota_strikes = min(self.quota_strikes + 1, 2)
            seconds = daily_pause if self.quota_strikes > 1 else minute_pause
            self.paused_until = max(self.paused_until, now + seconds)
            self.probe_until = 0.0
            self.tokens = min(self.tokens, 0.0)
            return self.paused_until - now

    def quota_answered(self, now: float) -> None:
        """The provider answered a request: its quota is not used up."""
        with self.lock:
            if now >= self.paused_until:
                self.quota_strikes = 0
                self.probe_until = 0.0

    def pause(self, now: float, seconds: float) -> float:
        """Hold requests back for *seconds*; never shortens a longer pause."""
        with self.lock:
            self._refill(now)
            self.paused_until = max(self.paused_until, now + seconds)
            self.tokens = min(self.tokens, 0.0)
            return self.paused_until - now

    def exhaust(self, now: float, seconds: float) -> None:
        self.pause(now, seconds)
        with self.lock:
            self.exhausted_until = self.paused_until

    def is_exhausted(self, now: float) -> bool:
        with self.lock:
            return now < self.exhausted_until

    def paused_for(self, now: float) -> float:
        with self.lock:
            return self.paused_until - now

    def is_idle(self, now: float) -> bool:
        """Back at full capacity and not paused: no different from a new bucket."""
        with self.lock:
            if self.quota_strikes and now <= self.paused_until + _QUOTA_MEMORY_SECONDS:
                return False
            if self.sent and self.sent[-1] > now - WINDOW_SECONDS:
                return False
            refilled = self.tokens + (now - self.updated) * self.refill_rate
            return refilled >= self.capacity and self.paused_until <= now


class RateLimiter:
    """
    Thread-safe rate limiter: one bucket per provider credential.

    Instantiate once and share across threads.

    Args:
        limits:   ``{provider: (requests_per_minute, burst)}`` on top of the
                  defaults; ``None`` reads ``Config.PROVIDER_RATE_LIMITS``.
                  Applied to every credential's bucket of that provider.
        max_wait: Longest ``wait()`` may sleep (``Config.RATE_LIMIT_MAX_WAIT_SECONDS``).
        max_buckets: Most buckets kept at once (least recently used dropped).
        clock / sleep / wall: Injectable for tests (*wall*: Unix time).
    """

    def __init__(
        self,
        limits: Optional[Mapping[str, Tuple[int, int]]] = None,
        *,
        max_wait: Optional[float] = None,
        max_buckets: int = DEFAULT_MAX_BUCKETS,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self._limits: Dict[str, Tuple[int, int]] = dict(_PROVIDER_LIMITS)
        self._limits.update(
            parse_limits(Config.PROVIDER_RATE_LIMITS) if limits is None else limits
        )
        self._max_wait = Config.RATE_LIMIT_MAX_WAIT_SECONDS if max_wait is None else max_wait
        self._max_buckets = max(1, int(max_buckets))
        self._clock = clock
        self._sleep = sleep
        self._wall = wall
        # (provider, credential id or None) -> bucket, least recently used first.
        self._buckets: "OrderedDict[Tuple[str, Optional[str]], _Bucket]" = OrderedDict()
        self._next_sweep = clock() + BUCKET_SWEEP_SECONDS
        self._lock = threading.Lock()

    def bucket_count(self) -> int:
        with self._lock:
            return len(self._buckets)

    def _get_bucket(self, provider: str, credential: Optional[str] = None) -> _Bucket:
        key = (provider, credential)
        with self._lock:
            now = self._clock()
            if now >= self._next_sweep:
                self._sweep(now)
            bucket = self._buckets.get(key)
            if bucket is None:
                rpm, burst = self._limits.get(provider, self._limits["_default"])
                bucket = _Bucket(
                    capacity=float(burst),
                    refill_rate=rpm / 60.0,
                    tokens=float(burst),
                    updated=now,
                    window_limit=rpm if provider in _WINDOWED_PROVIDERS else None,
                )
                self._buckets[key] = bucket
                while len(self._buckets) > self._max_buckets:
                    # Over the cap even after sweeping: drop the least recently
                    # used (its state is lost — only reached under abuse).
                    self._buckets.popitem(last=False)
            else:
                self._buckets.move_to_end(key)
            return bucket

    def _sweep(self, now: float) -> None:
        """Drop buckets no different from new ones (caller holds ``_lock``)."""
        for key in [k for k, b in self._buckets.items() if b.is_idle(now)]:
            del self._buckets[key]
        self._next_sweep = now + BUCKET_SWEEP_SECONDS

    def wait(
        self,
        provider: str,
        max_wait: Optional[float] = None,
        *,
        credential: Optional[str] = None,
    ) -> bool:
        """
        Take one request slot for *provider* with *credential* (a
        :func:`credential_id`; ``None``: the provider-wide bucket), sleeping
        at most *max_wait* seconds (never more than the configured budget).

        Returns:
            True once the slot is held: send the request. False when the
            next slot, or the end of a 429 pause, is further away than the
            budget: nothing is sent, the caller reports "rate limited".
        """
        budget = self._max_wait if max_wait is None else max(0.0, min(max_wait, self._max_wait))
        bucket = self._get_bucket(provider, credential)
        start = self._clock()
        delay = bucket.reserve(start, budget)
        if delay is None:
            log.debug("Rate limiter: no %s slot within %.1fs", provider, budget)
            return False
        if delay > 0:
            log.debug("Rate limiter: sleeping %.2fs for %s", delay, provider)
            self._sleep(delay)
        # Another worker may have hit HTTP 429 while this one slept.
        now = self._clock()
        paused = bucket.paused_for(now)
        if paused > 0:
            if now + paused > start + budget:
                return False
            self._sleep(paused)
        return True

    def backoff(
        self,
        provider: str,
        delay: Optional[float] = None,
        *,
        credential: Optional[str] = None,
    ) -> float:
        """
        Pause *provider* for *credential* (only that key's bucket) after
        HTTP 429 for *delay* seconds (its Retry-After),
        bounded to ``[MIN_BACKOFF_SECONDS, MAX_BACKOFF_SECONDS]``; ``None``
        means ``DEFAULT_BACKOFF_SECONDS``. A shorter delay never cuts an
        active pause short.

        Returns:
            Seconds until the provider may be called again.
        """
        seconds = DEFAULT_BACKOFF_SECONDS if delay is None else float(delay)
        if seconds != seconds:  # NaN
            seconds = DEFAULT_BACKOFF_SECONDS
        seconds = min(max(seconds, MIN_BACKOFF_SECONDS), MAX_BACKOFF_SECONDS)
        paused = self._get_bucket(provider, credential).pause(self._clock(), seconds)
        log.warning("Rate limit hit for %s — pausing %.0fs", provider, paused)
        return paused

    def quota_backoff(
        self,
        provider: str,
        delay: Optional[float] = None,
        *,
        credential: Optional[str] = None,
    ) -> float:
        """
        :meth:`backoff` for an answer that names a used-up quota. When the
        first request after such a pause is refused as well, the daily quota
        is taken to be used up: the key then pauses until the next probe
        (hourly, and right after 00:00 UTC when daily quotas reset).
        """
        minute = DEFAULT_BACKOFF_SECONDS if delay is None or delay != delay else float(delay)
        minute = min(max(minute, MIN_BACKOFF_SECONDS), MAX_BACKOFF_SECONDS)
        to_midnight = _DAY_SECONDS - self._wall() % _DAY_SECONDS + _MIDNIGHT_MARGIN_SECONDS
        paused = self._get_bucket(provider, credential).quota_refused(
            self._clock(), minute, min(DAILY_PROBE_SECONDS, to_midnight)
        )
        log.warning("Quota refusal from %s — pausing %.0fs", provider, paused)
        return paused

    def exhaust(self, provider: str, *, credential: Optional[str] = None) -> None:
        """
        The monthly quota of this key may be used up: nothing is sent with it
        for :data:`MONTHLY_PROBE_SECONDS`, and :meth:`exhausted` says why.
        """
        self._get_bucket(provider, credential).exhaust(self._clock(), MONTHLY_PROBE_SECONDS)
        log.warning(
            "Monthly quota of %s may be used up — pausing %.0fs", provider, MONTHLY_PROBE_SECONDS
        )

    def exhausted(self, provider: str, *, credential: Optional[str] = None) -> bool:
        """True during a pause that :meth:`exhaust` started."""
        return self._get_bucket(provider, credential).is_exhausted(self._clock())

    def quota_answered(self, provider: str, *, credential: Optional[str] = None) -> None:
        """A request got through: forget earlier quota refusals of this key."""
        self._get_bucket(provider, credential).quota_answered(self._clock())

    def slot_state(
        self, provider: str, slots: int = 1, *, credential: Optional[str] = None
    ) -> Tuple[float, bool]:
        """
        ``(seconds until *slots* requests may be sent, daily quota used up)``.
        Takes nothing; the daily flag is inferred (:meth:`quota_backoff`).
        """
        return self._get_bucket(provider, credential).peek(self._clock(), max(1, slots))

    def retry_after(
        self, provider: str, slots: int = 1, *, credential: Optional[str] = None
    ) -> float:
        """Seconds until *slots* requests may be sent; takes nothing."""
        return self.slot_state(provider, slots, credential=credential)[0]

    def requests_per_minute(self, provider: str) -> int:
        """The configured pace of *provider* (the same for every key)."""
        return self._limits.get(provider, self._limits["_default"])[0]
