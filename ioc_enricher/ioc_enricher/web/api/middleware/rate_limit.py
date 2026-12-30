"""
Per-IP, per-route fixed-window rate limiting.

Two backends share one ``check(route_key, client_id) -> Optional[int]``
contract:

* :class:`InMemoryRateLimiter` — per-process state. Fine for a single worker;
  **not** coordinated across workers.
* :class:`RedisRateLimiter` — shared fixed-window counters with native TTL.
  The recommended choice for any multi-worker production deployment.

:func:`build_rate_limiter` picks Redis when a URL is supplied and the
``redis`` package imports; otherwise it falls back to in-memory with a
warning. If Redis is configured but a *runtime* call fails, the Redis backend
fails **open** (logs a warning, allows the request) — a transient cache
outage must not take down the public API. Instead of failing fully open, the
Redis backend degrades to a per-process in-memory limiter for the duration of
the outage, so brute-force protection on the auth routes keeps working (with
per-worker rather than global counters). See SECURITY.md.

Design notes:

* Each ``(route_key, client_ip)`` pair gets its own 60-second window.
* Limits are configured per-route via ``configure`` (optionally with another
  window length). ``consume`` takes several units at once, all or nothing.
* The enrich routes additionally charge IOC units (:func:`charge_ioc_units`):
  one per unique IOC against a per-client per-minute budget and a
  per-principal daily quota, before any provider is called.
* Health/docs/static routes are unrestricted (the API layer never registers
  a limit for them).
* Client identity comes from :class:`ClientIdentityResolver`: the direct peer
  address, unless proxy-header trust is on *and* the peer is an explicitly
  configured trusted proxy. In that case ``X-Forwarded-For`` is walked
  right-to-left, skipping trusted hops, and the first untrusted address is
  the client. Left-most (client-supplied) entries are never trusted blindly.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import threading
import time
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Tuple, Union

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from ..security.device_cookie import identifier_digest


_WINDOW_SECONDS = 60.0
_PROBLEM_MEDIA_TYPE = "application/problem+json"
# One message for every per-client and per-account request limit, so a 429
# never tells which limit (or whether an account) was involved.
_RATE_LIMITED_DETAIL = "Rate limit exceeded. Slow down and try again."

log = logging.getLogger("ioc_enricher.web.ratelimit")

#: The window a charge was taken from: backend and window start / Redis key.
#: ``None`` when nothing was charged.
Window = Optional[Tuple[str, Union[float, str]]]


class InMemoryRateLimiter:
    """Tiny fixed-window per-(route, client) limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._limits: Dict[str, int] = {}
        self._windows: Dict[str, float] = {}
        self._state: Dict[Tuple[str, str], Tuple[float, int]] = defaultdict(
            lambda: (0.0, 0)
        )
        self._last_sweep = time.monotonic()

    def configure(
        self, route_key: str, per_minute: int, *, window_seconds: float = _WINDOW_SECONDS
    ) -> None:
        """*per_minute* units per *window_seconds* (60 unless given); <=0 = no limit."""
        with self._lock:
            self._limits[route_key] = max(0, int(per_minute))
            self._windows[route_key] = float(window_seconds)

    def reset(self) -> None:
        with self._lock:
            self._state.clear()

    def check(self, route_key: str, client_id: str) -> Optional[int]:
        """
        Return ``None`` if the request is allowed, or the number of seconds
        until the current window resets if it is rejected.
        """
        return self.consume(route_key, client_id, 1)

    def consume(self, route_key: str, client_id: str, units: int = 1) -> Optional[int]:
        """
        Take *units* from the window, all or nothing: ``None`` when they fit,
        otherwise the seconds until the window resets (nothing is taken).
        """
        return self.take(route_key, client_id, units)[0]

    def take(self, route_key: str, client_id: str, units: int = 1) -> Tuple[Optional[int], Window]:
        """:meth:`consume` that also names the window charged, for :meth:`release`."""
        units = max(1, int(units))
        with self._lock:
            limit = self._limits.get(route_key)
            if limit is None or limit <= 0:
                return None, None

            window = self._windows.get(route_key, _WINDOW_SECONDS)
            now = time.monotonic()
            self._sweep_expired(now)
            key = (route_key, client_id)
            current = self._state.get(key)
            if current is None or now - current[0] >= window:
                window_start, count = now, 0  # new window
            else:
                window_start, count = current

            if count + units > limit:
                self._state[key] = (window_start, count)
                return max(1, int(window - (now - window_start))), None

            self._state[key] = (window_start, count + units)
            return None, ("memory", window_start)

    def _sweep_expired(self, now: float) -> None:
        """
        Drop expired windows (at most once per minute; caller holds the lock).

        An expired entry behaves exactly like a missing one, so forgetting it
        changes no decision; it only bounds the state to the clients seen
        within the longest live window.
        """
        if now - self._last_sweep < _WINDOW_SECONDS:
            return
        self._last_sweep = now
        expired = [
            key
            for key, (start, _count) in self._state.items()
            if now - start >= self._windows.get(key[0], _WINDOW_SECONDS)
        ]
        for key in expired:
            del self._state[key]

    def release(self, route_key: str, client_id: str, units: int, window: Window) -> None:
        """
        Give back *units* taken by :meth:`take` in *window*. Once that window
        is over there is nothing to give back: its budget has been renewed.
        """
        with self._lock:
            current = self._state.get((route_key, client_id))
            if current is None or window != ("memory", current[0]):
                return
            window_start, count = current
            self._state[(route_key, client_id)] = (window_start, max(0, count - int(units)))


class RedisRateLimiter:
    """
    Redis-backed fixed-window limiter.

    For each ``(route_key, client_id)`` we ``INCR`` a per-minute-bucket key
    and set its TTL on first use. The bucket id is ``floor(now / 60)`` so the
    window rolls without a background sweep.

    On any Redis error ``check`` logs a warning and falls back to an
    in-process limiter, so an outage neither 500s the API nor removes
    throttling altogether.
    """

    _KEY_PREFIX = "ioc:ratelimit:"

    def __init__(self, client) -> None:
        self._client = client
        self._lock = threading.Lock()
        self._limits: Dict[str, int] = {}
        self._windows: Dict[str, float] = {}
        # Used only while Redis is unreachable: per-process counters are a
        # weaker guarantee than global ones, but far better than no limit.
        self._fallback = InMemoryRateLimiter()

    def configure(
        self, route_key: str, per_minute: int, *, window_seconds: float = _WINDOW_SECONDS
    ) -> None:
        with self._lock:
            self._limits[route_key] = max(0, int(per_minute))
            self._windows[route_key] = float(window_seconds)
        self._fallback.configure(route_key, per_minute, window_seconds=window_seconds)

    def _key(self, route_key: str, client_id: str) -> Tuple[str, int]:
        window = self._windows.get(route_key, _WINDOW_SECONDS)
        bucket = int(time.time() // window)
        return f"{self._KEY_PREFIX}{route_key}:{client_id}:{bucket}", int(window)

    def reset(self) -> None:
        self._fallback.reset()
        # Best-effort: only used by tests. Scans this limiter's namespace.
        try:
            for key in self._client.scan_iter(match=f"{self._KEY_PREFIX}*"):
                self._client.delete(key)
        except Exception:  # noqa: BLE001
            log.warning("redis-ratelimit-reset-failed")

    def check(self, route_key: str, client_id: str) -> Optional[int]:
        return self.consume(route_key, client_id, 1)

    def consume(self, route_key: str, client_id: str, units: int = 1) -> Optional[int]:
        """
        Take *units* from the shared window, all or nothing (see
        :meth:`InMemoryRateLimiter.consume`). One unit uses plain ``INCR``;
        more use ``INCRBY`` and are rolled back with ``DECRBY`` when rejected.
        """
        return self.take(route_key, client_id, units)[0]

    def take(self, route_key: str, client_id: str, units: int = 1) -> Tuple[Optional[int], Window]:
        """:meth:`consume` that also names the window charged, for :meth:`release`."""
        units = max(1, int(units))
        limit = self._limits.get(route_key)
        if limit is None or limit <= 0:
            return None, None

        key, window = self._key(route_key, client_id)
        try:
            count = self._client.incr(key) if units == 1 else self._client.incrby(key, units)
            if count == units:
                # First hit in this window — expire the key when the window
                # closes (plus a small grace margin).
                self._client.expire(key, window + 1)
            if count > limit:
                if units > 1:
                    # Rejected whole: a refused batch must not burn budget.
                    self._client.decrby(key, units)
                ttl = self._client.ttl(key)
                return (max(1, int(ttl)) if ttl and ttl > 0 else window), None
            return None, ("redis", key)
        except Exception:  # noqa: BLE001
            # A Redis blip must not 500 the public API — but must not disable
            # throttling either. Degrade to per-process counters.
            log.warning("redis-ratelimit-check-failed; using in-memory fallback")
            return self._fallback.take(route_key, client_id, units)

    def release(self, route_key: str, client_id: str, units: int, window: Window) -> None:
        """Give back *units* taken by :meth:`take` in *window* (see
        :meth:`InMemoryRateLimiter.release`)."""
        if window is None:
            return
        if window[0] == "memory":  # charged while Redis was unreachable
            self._fallback.release(route_key, client_id, units, window)
            return
        key, seconds = self._key(route_key, client_id)
        if window != ("redis", key):
            return  # that window is over
        try:
            # The key names its window: if it rolls right now, only the old
            # counter changes, never the new one.
            self._client.decrby(key, int(units))
            self._client.expire(key, seconds + 1)
        except Exception:  # noqa: BLE001
            log.warning("redis-ratelimit-release-failed; units not returned")


def build_rate_limiter(redis_url: Optional[str]):
    """
    Construct the best available rate limiter.

    Returns a :class:`RedisRateLimiter` when *redis_url* is set and the
    ``redis`` package is importable; otherwise an :class:`InMemoryRateLimiter`
    (with a warning, since that backend is not multi-worker safe).
    """
    if not redis_url:
        return InMemoryRateLimiter()
    try:
        import redis  # type: ignore

        client = redis.Redis.from_url(
            redis_url, socket_timeout=2, socket_connect_timeout=2
        )
        log.info("rate limiting: using Redis backend")
        return RedisRateLimiter(client)
    except Exception:  # noqa: BLE001
        log.warning(
            "redis package unavailable or misconfigured; "
            "falling back to in-memory rate limiting (not multi-worker safe)"
        )
        return InMemoryRateLimiter()


_ADMIN_ACCOUNT_ACTION_RE = re.compile(
    r"/admin/users/[^/]+/(?:sessions/revoke|password-reset|mfa/reset)/?"
)


#: AI comment requests per minute. Some failures cost no daily right, so
#: without a limit they could be repeated without end.
AI_COMMENT_ROUTE_KEY = "ai_comment"
#: The same limit per account, from any address or browser.
AI_COMMENT_ACCOUNT_ROUTE_KEY = "ai_comment_account"
AI_COMMENTS_PER_MINUTE = 5
_AI_COMMENT_RE = re.compile(r"/reports/[^/]+/ai-comment/?")


def _classify(path: str, method: str, api_prefix: str) -> Optional[str]:
    """Map a (method, path) to a configured route key, or None if exempt."""
    prefix = api_prefix.rstrip("/")
    if not path.startswith(prefix):
        return None

    rest = path[len(prefix):] or "/"
    if rest in {"/health", "/health/"}:
        return None  # health is never throttled

    method_u = method.upper()
    if rest in {"/enrich", "/enrich/"} and method_u == "POST":
        return "enrich"
    if rest in {"/enrich/batch", "/enrich/batch/"} and method_u == "POST":
        return "enrich_batch"
    if rest in {"/cache", "/cache/"} and method_u == "DELETE":
        return "clear_cache"
    # Administrator actions that send mail, end sessions or read much data.
    if method_u == "POST" and _ADMIN_ACCOUNT_ACTION_RE.fullmatch(rest):
        return "admin_action"
    if method_u == "GET" and rest.rstrip("/") == "/admin/audit/export":
        return "admin_export"
    if method_u == "POST" and _AI_COMMENT_RE.fullmatch(rest):
        return AI_COMMENT_ROUTE_KEY
    if rest in {"/auth/login", "/auth/login/"} and method_u == "POST":
        return "auth_login"
    if rest in {"/auth/refresh", "/auth/refresh/"} and method_u == "POST":
        return "auth_refresh"
    if method_u == "POST" and rest.rstrip("/") in {
        "/auth/register", "/auth/resend-verification", "/auth/forgot-password",
    }:
        return "auth_account"
    if method_u == "POST" and rest.rstrip("/") in {
        "/auth/verify-email", "/auth/reset-password",
    }:
        return "auth_code"
    if method_u in {"POST", "DELETE"} and rest.startswith("/me/provider-keys/"):
        return "provider_keys"
    # Self-service: these check the current password (guessing budget of a login).
    if (method_u == "POST" and rest.rstrip("/") in {
        "/me/password", "/me/email", "/me/sessions/revoke", "/me/role-request",
    }) or (method_u == "DELETE" and rest.rstrip("/") == "/me"):
        return "auth_login"
    if method_u == "POST" and rest.rstrip("/") == "/me/email/confirm":
        return "auth_code"
    # Second factor: a TOTP / recovery code is guessed like any one-time code;
    # disabling it also checks the password.
    if method_u == "POST" and rest.rstrip("/") in {"/auth/login/mfa", "/me/mfa/activate"}:
        return "auth_code"
    if method_u == "POST" and rest.rstrip("/") in {"/me/mfa/disable", "/me/mfa/setup"}:
        return "auth_login"
    return None


_IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
_IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


def _parse_ip(value: str) -> Optional[_IPAddress]:
    """
    Parse one forwarded-for hop. Accepts bare IPv4/IPv6, ``[v6]:port`` and
    ``v4:port``. IPv4-mapped IPv6 is normalised to IPv4. Returns ``None`` for
    anything else (``unknown``, obfuscated identifiers, garbage).
    """
    v = value.strip()
    if not v:
        return None
    if v.startswith("["):
        end = v.find("]")
        if end == -1:
            return None
        v = v[1:end]
    elif v.count(":") == 1:
        v = v.split(":", 1)[0]  # IPv4 with port
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


#: IPv6 clients are limited per /64: one subscriber usually holds a whole
#: /64 (often more), so per-address buckets could be reset at will by rotating
#: addresses. IPv4 stays per address.
_IPV6_BUCKET_PREFIX = 64


def _bucket(ip: _IPAddress) -> str:
    """The rate-limit identity of a client address (IPv6: its /64 network)."""
    if isinstance(ip, ipaddress.IPv6Address):
        return str(ipaddress.IPv6Network((ip, _IPV6_BUCKET_PREFIX), strict=False))
    return str(ip)


class ClientIdentityResolver:
    """
    Derive the rate-limit identity of a request.

    * Proxy trust off, or no trusted proxies configured -> direct peer.
    * Peer is not a trusted proxy (e.g. someone reaching the app port
      directly) -> direct peer; its forwarding headers are ignored.
    * Otherwise walk ``X-Forwarded-For`` from the right. Each trusted hop is
      skipped; the first untrusted address is the client. A malformed hop
      stops the walk and the last trusted address seen is used, because
      nothing to its left can be attributed reliably.
    """

    def __init__(self, *, trust_proxy: bool, trusted_proxies: Iterable[str] = ()) -> None:
        networks: List[_IPNetwork] = []
        for entry in trusted_proxies:
            try:
                networks.append(ipaddress.ip_network(entry.strip(), strict=False))
            except ValueError:
                log.warning("ignoring invalid trusted proxy entry: %r", entry)
        self._networks = tuple(networks)
        self._trust_proxy = bool(trust_proxy)
        if self._trust_proxy and not self._networks:
            log.warning(
                "IOC_WEB_TRUST_PROXY_HEADERS is on but IOC_WEB_TRUSTED_PROXIES is "
                "empty; X-Forwarded-For will be ignored"
            )

    def _is_trusted(self, ip: _IPAddress) -> bool:
        return any(ip.version == n.version and ip in n for n in self._networks)

    def resolve(self, request: Request) -> str:
        client = request.client
        peer_raw = client.host if client and client.host else None
        if peer_raw is None:
            return "unknown"
        peer = _parse_ip(peer_raw)
        if peer is None:
            return peer_raw
        if not self._trust_proxy or not self._networks or not self._is_trusted(peer):
            return _bucket(peer)

        hops: List[str] = []
        for line in request.headers.getlist("x-forwarded-for"):
            hops.extend(line.split(","))

        current = peer
        for hop in reversed(hops):
            ip = _parse_ip(hop)
            if ip is None:
                break
            current = ip
            if not self._is_trusted(ip):
                break
        return _bucket(current)


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        limiter: InMemoryRateLimiter,
        *,
        api_prefix: str,
        trust_proxy: bool,
        trusted_proxies: Iterable[str] = (),
    ):
        super().__init__(app)
        self._limiter = limiter
        self._prefix = api_prefix
        self._identity = ClientIdentityResolver(
            trust_proxy=trust_proxy, trusted_proxies=trusted_proxies
        )

    async def dispatch(self, request: Request, call_next):
        route_key = _classify(request.url.path, request.method, self._prefix)
        if route_key is not None:
            client_id = self._identity.resolve(request)
            # The enrich routes charge IOC units against the same identity.
            request.state.rate_limit_client_id = client_id
            retry_after = self._limiter.check(route_key, client_id)
            if retry_after is not None:
                return too_many_requests(request, retry_after, _RATE_LIMITED_DETAIL)
        return await call_next(request)


def too_many_requests(
    request: Request, retry_after: int, detail: str, *, problem: str = "rate-limit"
) -> JSONResponse:
    """
    The RFC 7807 429 response (with ``Retry-After``) every limit returns.
    *problem* names the type when the reason is not a limit.
    """
    body = {
        "type": f"https://errors.ioc-enricher.local/{problem}",
        "title": "Too many requests",
        "status": 429,
        "detail": detail,
        "instance": request.url.path,
        "request_id": getattr(request.state, "request_id", None),
        "retry_after_seconds": retry_after,
    }
    return JSONResponse(
        status_code=429,
        content=body,
        media_type=_PROBLEM_MEDIA_TYPE,
        headers={"Retry-After": str(retry_after)},
    )


# ---------------------------------------------------------------------------
# Login attempts per account
# ---------------------------------------------------------------------------

#: Login attempts per account, from any client: the per-client limit alone
#: does not stop a guesser spread over many addresses.
LOGIN_ACCOUNT_ROUTE_KEY = "auth_login_account"
LOGIN_ACCOUNT_WINDOW_SECONDS = 900.0


def charge_login_account(
    request: Request, identifier: str, *, known_device: Optional[str] = None
) -> Optional[JSONResponse]:
    """
    Count one login attempt against the account named by *identifier*.

    Called before the password is checked, so attempts (not failures) are
    counted and a 429 never tells whether a guess was right. The key is a
    digest of the case-folded identifier, so unknown names are throttled the
    same way as real accounts and no username is stored in the limiter.

    *known_device* is the id of a browser that signed in to this account
    before (:mod:`..security.device_cookie`). It has a budget of its own, of
    the same size: attempts made elsewhere cannot lock the owner out, and it
    does not add guesses to the budget strangers share.
    Returns the 429 to send, or ``None``. No-op when rate limiting is off.
    """
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is None:
        return None
    key = f"device:{known_device}" if known_device else identifier_digest(identifier)
    retry_after = limiter.check(LOGIN_ACCOUNT_ROUTE_KEY, key)
    if retry_after is None:
        return None
    log.warning("login-account-rate-limited")
    return too_many_requests(request, retry_after, _RATE_LIMITED_DETAIL)


#: Live provider-key checks per account (the per-client limit of the same size
#: covers every ``/me/provider-keys`` request; this one follows the account).
PROVIDER_KEY_ACCOUNT_ROUTE_KEY = "provider_keys_account"


def charge_provider_key_check(request: Request, account_id: int) -> Optional[JSONResponse]:
    """Count one live key check against the account, before it is sent.
    Returns the 429 to send, or ``None``. No-op when rate limiting is off."""
    return _charge_account(request, PROVIDER_KEY_ACCOUNT_ROUTE_KEY, account_id)


def charge_ai_comment(request: Request, account_id: int) -> Optional[JSONResponse]:
    """Like :func:`charge_provider_key_check`, for a request to the AI comment
    route."""
    return _charge_account(request, AI_COMMENT_ACCOUNT_ROUTE_KEY, account_id)


def _charge_account(request: Request, route_key: str, account_id: int) -> Optional[JSONResponse]:
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is None:
        return None
    retry_after = limiter.check(route_key, str(account_id))
    if retry_after is None:
        return None
    return too_many_requests(request, retry_after, _RATE_LIMITED_DETAIL)


# ---------------------------------------------------------------------------
# IOC units: what an enrichment request costs third-party provider quotas
# ---------------------------------------------------------------------------

#: Per-client per-minute IOC budget. ``POST /enrich`` takes one unit,
#: ``POST /enrich/batch`` one per unique IOC (on top of the request limits).
#: An IOC served from the caller's own cache costs none: the server decides
#: that (``EnrichmentService.cached_iocs``), never the request.
IOC_UNITS_ROUTE_KEY = "enrich_ioc_units"
#: Per-principal (``Principal.subject``) daily IOC quota, in the same units.
IOC_DAILY_ROUTE_KEY = "enrich_ioc_daily"
DAILY_WINDOW_SECONDS = 86_400.0


def _ioc_unit_identities(request: Request, subject: Optional[str]) -> Tuple[str, str]:
    """``(client_id, principal_id)`` the IOC units are counted against."""
    client_id = getattr(request.state, "rate_limit_client_id", None) or (
        request.client.host if request.client and request.client.host else "unknown"
    )
    # Per-key quota identity for API-key clients (set by the auth dependency);
    # every other principal is counted by its subject.
    principal_id = getattr(request.state, "quota_subject", None) or subject or "anonymous"
    return client_id, principal_id


def refund_ioc_units(request: Request, units: int, subject: Optional[str]) -> None:
    """
    Give back *units* charged by :func:`charge_ioc_units` for IOCs that were
    never looked up (a batch item skipped once its time budget ran out), to
    both the per-minute budget and the daily quota. No-op when rate limiting
    is disabled.

    Units return only to the windows they were charged in. A long batch can
    end after its minute is over; crediting the next minute would let the
    client exceed that one's budget.
    """
    limiter = getattr(request.app.state, "rate_limiter", None)
    charged, minute, day = getattr(request.state, "ioc_units_charged", (0, None, None))
    units = min(int(units), charged)
    if limiter is None or units <= 0:
        return
    request.state.ioc_units_charged = (charged - units, minute, day)
    client_id, principal_id = _ioc_unit_identities(request, subject)
    limiter.release(IOC_UNITS_ROUTE_KEY, client_id, units, minute)
    limiter.release(IOC_DAILY_ROUTE_KEY, principal_id, units, day)


def charge_ioc_units(
    request: Request, units: int, subject: Optional[str], *, refundable: bool = True
) -> Optional[JSONResponse]:
    """
    Charge *units* IOC lookups to the caller before any provider is called.

    Returns ``None`` when they fit both the client's per-minute IOC budget and
    the principal's daily quota, otherwise the 429 response to send. All or
    nothing: a rejected request takes no units from either budget, so a batch
    is never run partially. No-op when rate limiting is disabled (no limiter
    on ``app.state``). A charge made while a batch already runs is not
    *refundable*: it leaves what :func:`refund_ioc_units` gives back alone.
    """
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is None or units <= 0:
        return None
    client_id, principal_id = _ioc_unit_identities(request, subject)

    retry_after, minute = limiter.take(IOC_UNITS_ROUTE_KEY, client_id, units)
    if retry_after is not None:
        return too_many_requests(
            request, retry_after,
            "IOC rate limit exceeded: this request needs more IOC lookups than "
            "remain in the current minute. Slow down and try again.",
        )
    retry_after, day = limiter.take(IOC_DAILY_ROUTE_KEY, principal_id, units)
    if retry_after is not None:
        limiter.release(IOC_UNITS_ROUTE_KEY, client_id, units, minute)
        log.warning("daily-ioc-quota-exceeded units=%d", units)
        return too_many_requests(
            request, retry_after, "Daily IOC quota exceeded. Try again later."
        )
    if refundable:
        request.state.ioc_units_charged = (units, minute, day)
    return None
