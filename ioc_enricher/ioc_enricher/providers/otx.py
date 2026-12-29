"""
AlienVault OTX (Open Threat Exchange) API provider.

Supported IOC types: IPv4, IPv6, domain, URL, MD5, SHA1, SHA256
Docs: https://otx.alienvault.com/api
"""
from __future__ import annotations

import urllib.parse
from typing import Any, Dict, FrozenSet, List, Tuple

from ..core.redact import redact_url
from ..models import IOCType, ProviderResult, ProviderStatus
from ._fields import InvalidResponse, integer, required_count, text
from .base import BaseProvider


def _pulse_info(raw: Dict[str, Any]) -> Tuple[int, List[Dict[str, Any]]]:
    """
    ``(pulse count, pulses)`` from a ``general`` section answer.

    The count is the evidence: when it is missing the answer is invalid, not
    "0 pulses".
    """
    info = raw.get("pulse_info")
    if not isinstance(info, dict):
        raise InvalidResponse("no pulse_info object")
    pulse_count = required_count(info.get("count"), "pulse_info.count")
    pulses = info.get("pulses")
    return pulse_count, (
        [p for p in pulses if isinstance(p, dict)] if isinstance(pulses, list) else []
    )


#: Bounds of the pulse context lists (``tags``, ``malware_families``,
#: ``industries``): pulses read, items kept, characters per item.
_CONTEXT_PULSES = 50
_CONTEXT_ITEMS = 15
_CONTEXT_ITEM_LEN = 64

# A malware family is a string or a record; the first string among these keys
# names it.
_FAMILY_NAME_KEYS = ("display_name", "name", "id")


def _family_name(item: Any) -> Any:
    if isinstance(item, dict):
        for key in _FAMILY_NAME_KEYS:
            if isinstance(item.get(key), str):
                return item[key]
        return None
    return item


def _pulse_context(pulses: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """
    Deduplicated ``tags``, ``malware_families`` and ``industries`` across the
    pulses; a list no pulse carries a value for is left out.
    """
    context: Dict[str, List[str]] = {}
    for field in ("tags", "malware_families", "industries"):
        seen: set = set()
        values: List[str] = []
        for pulse in pulses[:_CONTEXT_PULSES]:
            items = pulse.get(field)
            if not isinstance(items, list):
                continue
            for item in items:
                if field == "malware_families":
                    item = _family_name(item)
                name = text(item, _CONTEXT_ITEM_LEN)
                name = name.strip() if name else None
                if not name or name.casefold() in seen:
                    continue
                seen.add(name.casefold())
                values.append(name)
                if len(values) >= _CONTEXT_ITEMS:
                    break
            if len(values) >= _CONTEXT_ITEMS:
                break
        if values:
            context[field] = values
    return context


class OTXProvider(BaseProvider):
    """AlienVault OTX community threat intelligence provider."""

    BASE_URL = "https://otx.alienvault.com/api/v1"

    SUPPORTED_IOC_TYPES: FrozenSet[IOCType] = frozenset(
        [
            IOCType.IPV4, IOCType.IPV6,
            IOCType.DOMAIN,
            IOCType.URL,
            IOCType.MD5, IOCType.SHA1, IOCType.SHA256,
        ]
    )

    @property
    def name(self) -> str:
        return "AlienVault OTX"

    def _get_headers(self) -> Dict[str, str]:
        return {"X-OTX-API-KEY": self._api_key, "Accept": "application/json"}

    def check_key(self) -> ProviderResult:
        """
        Ask OTX about the key itself (``GET /users/me``: "Validate your API
        Key configuration", https://otx.alienvault.com/assets/static/external_api.html).
        The indicator endpoints answer without a key, so they prove nothing.
        An unknown key gets HTTP 403.
        """
        result = self._request("GET", f"{self.BASE_URL}/users/me")
        if result.status == ProviderStatus.NOT_FOUND:
            return self._invalid(result, "no account for the key")
        return result

    # ------------------------------------------------------------------
    # Lookups
    # ------------------------------------------------------------------

    def lookup_ip(self, ip: str) -> ProviderResult:
        # OTX files IPv4 and IPv6 indicators under separate sections.
        section = "IPv6" if ":" in ip else "IPv4"
        result = self._request("GET", f"{self.BASE_URL}/indicators/{section}/{ip}/general")
        if not result.is_success():
            return result
        return self._parse_ip_domain(result, "ip", ip, section)

    def lookup_domain(self, domain: str) -> ProviderResult:
        result = self._request(
            "GET", f"{self.BASE_URL}/indicators/domain/{domain}/general"
        )
        if not result.is_success():
            return result
        return self._parse_ip_domain(result, "domain", domain, "domain")

    def lookup_hash(self, file_hash: str) -> ProviderResult:
        result = self._request(
            "GET", f"{self.BASE_URL}/indicators/file/{file_hash}/general"
        )
        if not result.is_success():
            return result
        raw = result.data
        try:
            pulse_count, pulses = _pulse_info(raw)
        except InvalidResponse as exc:
            return self._invalid(result, str(exc))
        result.data = {
            "hash": file_hash,
            "pulse_count": pulse_count,
            "file_type": text(raw.get("file_type"), 64),
            "file_class": text(raw.get("file_class"), 64),
            **_pulse_context(pulses),
        }
        return result

    def lookup_url(self, url: str) -> ProviderResult:
        # Only the redacted URL leaves the process (see ``core.redact``).
        encoded = urllib.parse.quote(redact_url(url), safe="")
        result = self._request(
            "GET", f"{self.BASE_URL}/indicators/url/{encoded}/general"
        )
        if not result.is_success():
            return result
        raw = result.data
        try:
            pulse_count, pulses = _pulse_info(raw)
        except InvalidResponse as exc:
            return self._invalid(result, str(exc))
        result.data = {
            "url": url,
            "pulse_count": pulse_count,
            "domain": text(raw.get("domain")),
            "alexa": text(raw.get("alexa")),
            **_pulse_context(pulses),
        }
        return result

    # ------------------------------------------------------------------
    # Shared parser
    # ------------------------------------------------------------------

    def _parse_ip_domain(
        self,
        result: ProviderResult,
        key: str,
        value: str,
        indicator_type: str,
    ) -> ProviderResult:
        raw = result.data
        try:
            pulse_count, pulses = _pulse_info(raw)
        except InvalidResponse as exc:
            return self._invalid(result, str(exc))
        result.data = {
            key: value,
            "pulse_count": pulse_count,
            "pulse_references": [
                {"name": text(p.get("name")), "author": text(p.get("author_name"), 64)}
                for p in pulses[:5]
            ],
            "reputation": integer(raw.get("reputation")),
            "country_code": text(raw.get("country_code"), 8),
            "country_name": text(raw.get("country_name"), 64),
            "asn": text(raw.get("asn"), 128),
            "city": text(raw.get("city"), 64),
            "whois": text(raw.get("whois")),
            "alexa": text(raw.get("alexa")),
            **_pulse_context(pulses),
        }
        return result
