"""
Known-device cookie: a browser that has signed in to an account before.

The per-account login limit stops a guesser spread over many addresses, but
on its own it also lets that guesser lock the owner out. A browser holding
this cookie gets its own attempt budget for the account (OWASP "device
cookies"), so attempts made elsewhere do not count against it.

The cookie is no credential: it proves no identity, opens no session, and the
password (and second factor) are still required. It carries a random id, an
expiry and one MAC per login name of the account; never the names themselves.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Iterable, Optional

from starlette.requests import Request
from starlette.responses import Response

from ...settings import WebSettings

DEVICE_COOKIE_NAME = "ioc_known_device"
DEVICE_COOKIE_TTL_SECONDS = 90 * 24 * 3600

_MAX_COOKIE_LEN = 512
_MAX_NAMES = 2  # username and e-mail


def identifier_digest(identifier: str) -> str:
    """The limiter key of a login name (case-folded; no name is stored)."""
    return hashlib.sha256(identifier.strip().casefold().encode("utf-8")).hexdigest()


def _mac(secret: str, device_id: str, expires: str, digest: str) -> str:
    # A key of its own, so a MAC made here can never pass for a JWT signature.
    key = hmac.new(secret.encode("utf-8"), b"ioc-known-device-v1", hashlib.sha256).digest()
    message = f"{device_id}.{expires}.{digest}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def remember_device(
    response: Response, settings: WebSettings, secret: str, names: Iterable[Optional[str]]
) -> None:
    """Mark this browser as known for the account *names*; call after a full sign-in only."""
    device_id = secrets.token_hex(16)
    expires = str(int(time.time()) + DEVICE_COOKIE_TTL_SECONDS)
    digests = list(dict.fromkeys(identifier_digest(n) for n in names if n))[:_MAX_NAMES]
    response.set_cookie(
        key=DEVICE_COOKIE_NAME,
        value=".".join([device_id, expires, *(_mac(secret, device_id, expires, d) for d in digests)]),
        max_age=DEVICE_COOKIE_TTL_SECONDS,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
        path=settings.refresh_cookie_path,
    )


def known_device(request: Request, secret: str, identifier: str) -> Optional[str]:
    """The device id when this browser is known for *identifier*, else ``None``."""
    raw = request.cookies.get(DEVICE_COOKIE_NAME)
    if not raw or len(raw) > _MAX_COOKIE_LEN or not raw.isascii():
        return None
    device_id, _, rest = raw.partition(".")
    expires, _, macs = rest.partition(".")
    if not device_id or not macs or not expires.isdigit() or len(expires) > 12:
        return None
    if int(expires) <= time.time():
        return None
    expected = _mac(secret, device_id, expires, identifier_digest(identifier))
    if any(hmac.compare_digest(expected, mac) for mac in macs.split(".")[:_MAX_NAMES]):
        return device_id
    return None
