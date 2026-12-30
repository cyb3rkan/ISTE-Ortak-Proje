"""
Live check of a user's provider API key.

The key is tried against the real provider with one harmless probe (the
public resolver ``8.8.8.8`` for IP providers; ZeroBounce's documented
sandbox address, which uses no credits; OTX's account endpoint, because its
IP lookup answers without a key). One request, never repeated: a retry could
be charged to the user's quota. Only this check can produce
``verified``. The provider's answer is reduced to a status — its error text,
and the key, are never logged or returned; the log names only the kind of
failure (``timeout``, ``dns``, ``tls``, ``http_503`` ...).

A check ends within :data:`CHECK_TIMEOUT_SECONDS`, name resolution included.
It only returns a status: one still running after that has nobody left to
report to and changes nothing.
"""
from __future__ import annotations

import logging
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Callable, Dict, Iterator, List, Optional, Tuple

from ....models.result import ProviderStatus
from ....providers import (
    AbuseIPDBProvider,
    CrowdSecProvider,
    OTXProvider,
    ShodanProvider,
    VirusTotalProvider,
    ZeroBounceProvider,
)
from ....providers.base import call_deadline
from ....providers.usage import OnSent
from ....utils.config import Config

log = logging.getLogger("ioc_enricher.web.auth")

#: Hard limit of one check. The request gets a little less, so its own
#: timeout normally ends it; the rest covers what has none (DNS).
CHECK_TIMEOUT_SECONDS = 14.5
_REQUEST_SECONDS = 13.5
#: Longest wait for our own rate limiter's slot; most of the time belongs to
#: the provider.
_SLOT_WAIT_SECONDS = 3.0

#: Check outcome (never a stored status): our own rate limiter held the
#: request back, so nothing was learned about the key or the provider.
NOT_SENT = "not_sent"

#: provider id -> (provider class, method, its arguments)
_PROBES: Dict[str, tuple] = {
    "virustotal": (VirusTotalProvider, "lookup_ip", "8.8.8.8"),
    "abuseipdb": (AbuseIPDBProvider, "lookup_ip", "8.8.8.8"),
    "shodan": (ShodanProvider, "lookup_ip", "8.8.8.8"),
    "otx": (OTXProvider, "check_key"),
    "crowdsec": (CrowdSecProvider, "lookup_ip", "8.8.8.8"),
    "zerobounce": (ZeroBounceProvider, "lookup_email", "valid@example.com"),
}

#: Display names, as the providers report themselves.
PROVIDER_NAMES: Dict[str, str] = {
    "virustotal": "VirusTotal",
    "abuseipdb": "AbuseIPDB",
    "shodan": "Shodan",
    "otx": "AlienVault OTX",
    "crowdsec": "CrowdSec",
    "zerobounce": "ZeroBounce",
}

#: provider id -> Config attribute holding the server key.
SERVER_KEY_ATTRS: Dict[str, str] = {
    "virustotal": "VIRUSTOTAL_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "shodan": "SHODAN_API_KEY",
    "otx": "OTX_API_KEY",
    "crowdsec": "CROWDSEC_CTI_KEY",
    "zerobounce": "ZEROBOUNCE_API_KEY",
}

ProviderKeyChecker = Callable[[str, str], str]

#: Providers that refuse an unknown key with HTTP 403 instead of 401.
_INVALID_IS_403 = frozenset({"crowdsec", "otx"})
#: No HTTP answer at all (``network_failure_kind``).
_UNREACHABLE = frozenset({"timeout", "dns", "tls", "proxy", "connection"})


_on_sent: ContextVar[Optional[OnSent]] = ContextVar("provider_key_check_on_sent", default=None)


@contextmanager
def counting(on_sent: OnSent) -> Iterator[None]:
    """Report the requests of the checks made inside the block to *on_sent*."""
    token = _on_sent.set(on_sent)
    try:
        yield
    finally:
        _on_sent.reset(token)


def check_provider_key(provider: str, api_key: str) -> str:
    """Try *api_key* against *provider*; return a stored key status or
    :data:`NOT_SENT`. Never raises and never takes longer than
    :data:`CHECK_TIMEOUT_SECONDS`."""
    if provider not in _PROBES:
        return "unexpected_error"
    start = time.monotonic()
    answer: List[Tuple[str, str]] = []
    # requests bounds the connection and each read, not name resolution or
    # the total, so the check runs in a thread that can be left behind.
    on_sent = _on_sent.get()
    worker = threading.Thread(
        target=lambda: answer.append(
            _probe(provider, api_key, start + _REQUEST_SECONDS, on_sent)
        ),
        name=f"provider-key-check-{provider}", daemon=True,
    )
    worker.start()
    worker.join(CHECK_TIMEOUT_SECONDS)
    status, kind = answer[0] if answer else ("provider_unreachable", "timeout")
    if status != "verified":
        log.warning(
            "provider-key-check-failed provider=%s failure=%s seconds=%.1f",
            provider, kind, time.monotonic() - start,
        )
    return status


def _probe(
    provider: str, api_key: str, deadline: float, on_sent: Optional[OnSent] = None
) -> Tuple[str, str]:
    """``(status, kind of failure)`` of one request to *provider*."""
    cls, method, *args = _PROBES[provider]
    try:
        client = cls(api_key=api_key, timeout=Config.REQUEST_TIMEOUT, http_retries=0)
        client.slot_wait_seconds = _SLOT_WAIT_SECONDS
        client.on_sent = on_sent
        with call_deadline(deadline):
            result = getattr(client, method)(*args)
    except Exception as exc:  # noqa: BLE001 — a check must never raise
        return "unexpected_error", type(exc).__name__

    kind = client.last_outcome or "unknown"
    if result.status in (ProviderStatus.SUCCESS, ProviderStatus.NOT_FOUND):
        return "verified", kind
    if kind == NOT_SENT:
        return NOT_SENT, "own_rate_limit"
    if result.status == ProviderStatus.RATE_LIMITED:
        return "rate_limited", kind
    if kind in _UNREACHABLE:
        return "provider_unreachable", kind
    if result.failure == "key_rejected":
        forbidden = kind == "http_403" and provider not in _INVALID_IS_403
        return ("permission_denied" if forbidden else "invalid"), kind
    # It answered, but not about the key (5xx, another 4xx, a broken body).
    return "unexpected_error", kind


def server_key_configured(provider: str) -> bool:
    attr = SERVER_KEY_ATTRS.get(provider)
    return bool(attr and getattr(Config, attr, ""))

