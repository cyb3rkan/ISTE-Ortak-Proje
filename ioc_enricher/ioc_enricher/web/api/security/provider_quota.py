"""
Asking VirusTotal and ZeroBounce how much of a key's quota is left.

Neither request costs quota (VirusTotal:
https://docs.virustotal.com/docs/quota-consumption, ZeroBounce: getcredits).
VirusTotal's address holds the key itself (``/users/{key}/overall_quotas``),
so nothing about the request leaves this module but a :class:`QuotaReading`
or a fixed word: no exception, its text or its cause, no redirect is followed
(it would carry the address elsewhere), and urllib3's own records have their
paths replaced by ``utils.logger``.
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any, Callable, Dict, Literal, Union

import requests

from ....providers import base as provider_base
from ....providers.usage import QuotaReading
from ....utils.rate_limiter import credential_id
from .account_store import next_utc_midnight

log = logging.getLogger("ioc_enricher.web.auth")

#: "invalid": the provider says the key is not valid. "unavailable": no answer
#: that can be used. "not_sent": our own rate limiter had no free slot.
QuotaFailure = Literal["invalid", "unavailable", "not_sent"]

_TIMEOUT = (5.0, 8.0)
_VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/users/{key}/overall_quotas"
_ZEROBOUNCE_URL = "https://api.zerobounce.net/v2/getcredits"
#: The only form a VirusTotal key has; anything else never enters an address.
_VIRUSTOTAL_KEY = re.compile(r"[0-9a-fA-F]{64}")


def _number(value: Any) -> int:
    """A whole number from JSON (ZeroBounce sends it as text)."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError("not a number")
    return int(value)


def _virustotal(api_key: str) -> Union[QuotaReading, QuotaFailure]:
    if not _VIRUSTOTAL_KEY.fullmatch(api_key):
        return "unavailable"
    # It may count against the minute's requests: take a slot, never wait for
    # one, so an enrichment is not held up.
    if not provider_base._default_limiter.wait(
        "VirusTotal", max_wait=0, credential=credential_id(api_key)
    ):
        return "not_sent"
    resp = requests.get(
        _VIRUSTOTAL_URL.format(key=api_key),
        headers={"x-apikey": api_key, "Accept": "application/json"},
        timeout=_TIMEOUT, allow_redirects=False,
    )
    if resp.status_code != 200:
        return "unavailable"
    daily = resp.json()["data"]["api_requests_daily"]
    quota = daily.get("user") or daily["group"]
    limit, used = _number(quota["allowed"]), _number(quota["used"])
    if limit < 0 or used < 0:
        return "unavailable"
    return QuotaReading(limit, used, max(0, limit - used), next_utc_midnight(time.time()))


def _zerobounce(api_key: str) -> Union[QuotaReading, QuotaFailure]:
    resp = requests.post(
        _ZEROBOUNCE_URL, data={"api_key": api_key},
        timeout=_TIMEOUT, allow_redirects=False,
    )
    if resp.status_code != 200:
        return "unavailable"
    credits = _number(resp.json()["Credits"])
    if credits == -1:
        return "invalid"
    return QuotaReading(remaining=credits) if credits >= 0 else "unavailable"


_READERS: Dict[str, Callable[[str], Union[QuotaReading, QuotaFailure]]] = {
    "virustotal": _virustotal, "zerobounce": _zerobounce,
}


def read_quota(provider: str, api_key: str) -> Union[QuotaReading, QuotaFailure]:
    """One request, never repeated. Never raises."""
    try:
        return _READERS[provider](api_key)
    except Exception as exc:  # noqa: BLE001 — its text may hold the key
        log.warning("provider-quota-unavailable provider=%s error=%s", provider, type(exc).__name__)
        return "unavailable"
