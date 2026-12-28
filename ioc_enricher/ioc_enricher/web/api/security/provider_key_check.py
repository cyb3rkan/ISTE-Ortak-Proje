"""
Live check of a user's provider API key.

The key is tried against the real provider with one harmless probe (the
public resolver ``8.8.8.8`` for IP providers; ZeroBounce's documented
sandbox address, which uses no credits). Only this check can produce
``verified``. The provider's answer is reduced to a status — its error text,
and the key, are never logged or returned.
"""
from __future__ import annotations

import logging
import re
from typing import Callable, Dict

from ....models.result import ProviderStatus
from ....providers import (
    AbuseIPDBProvider,
    CrowdSecProvider,
    OTXProvider,
    ShodanProvider,
    VirusTotalProvider,
    ZeroBounceProvider,
)
from ....utils.config import Config

log = logging.getLogger("ioc_enricher.web.auth")

#: provider id -> (provider class, lookup method, probe value)
_PROBES: Dict[str, tuple] = {
    "virustotal": (VirusTotalProvider, "lookup_ip", "8.8.8.8"),
    "abuseipdb": (AbuseIPDBProvider, "lookup_ip", "8.8.8.8"),
    "shodan": (ShodanProvider, "lookup_ip", "8.8.8.8"),
    "otx": (OTXProvider, "lookup_ip", "8.8.8.8"),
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

_HTTP_401 = re.compile(r"\b401\b")
_HTTP_403 = re.compile(r"\b403\b")
_REJECTED = re.compile(r"rejected the API key|invalid api key|unauthori[sz]ed", re.I)


def check_provider_key(provider: str, api_key: str) -> str:
    """Try *api_key* against *provider*; return a stored key status."""
    entry = _PROBES.get(provider)
    if entry is None:
        return "unexpected_error"
    cls, method, probe = entry
    try:
        client = cls(api_key=api_key, timeout=Config.REQUEST_TIMEOUT)
        result = getattr(client, method)(probe)
    except Exception as exc:  # noqa: BLE001 — a check must never raise
        log.warning("provider-key-check-failed provider=%s error=%s", provider, type(exc).__name__)
        return "unexpected_error"

    if result.status in (ProviderStatus.SUCCESS, ProviderStatus.NOT_FOUND):
        return "verified"
    if result.status == ProviderStatus.RATE_LIMITED:
        return "rate_limited"
    if result.status == ProviderStatus.TIMEOUT:
        return "provider_unreachable"
    error = result.error or ""
    if _HTTP_403.search(error):
        # CrowdSec refuses an invalid key with 403, not 401.
        return "invalid" if provider == "crowdsec" else "permission_denied"
    if _HTTP_401.search(error) or _REJECTED.search(error):
        return "invalid"
    if result.status == ProviderStatus.ERROR:
        return "provider_unreachable"
    return "unexpected_error"


def server_key_configured(provider: str) -> bool:
    attr = SERVER_KEY_ATTRS.get(provider)
    return bool(attr and getattr(Config, attr, ""))

