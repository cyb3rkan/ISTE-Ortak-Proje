"""
CrowdSec CTI provider.

CrowdSec aggregates what its community's security engines report about an IP:
an overall reputation, the attack behaviours seen, and whether the address
belongs to a known harmless service (``false_positives``).

Endpoint (https://docs.crowdsec.net/u/cti_api/intro):
    * ``GET /v2/smoke/{ip}`` — key in the ``x-api-key`` header. The free key
      answers 120 requests a *month*, so nothing here repeats a request: no
      HTTP retries, and a 429 is taken as "the month's quota may be used up"
      (see ``BaseProvider.MONTHLY_QUOTA``).

HTTP 403 is how CrowdSec refuses an invalid key (it does not use 401). A 404
means it has no record of the IP: no evidence either way, never a verdict.

The evidence fields are checked against the documented values; anything else
makes the whole answer invalid. Context fields (network, country, dates) are
dropped when they have the wrong type.

Supported IOC types: IPv4, IPv6
Docs: https://docs.crowdsec.net/u/cti_api/taxonomy/cti_object
"""
from __future__ import annotations

import math
from typing import Any, Dict, FrozenSet, List, Optional, Union

from ..models import IOCType, ProviderResult, ProviderStatus
from ._fields import InvalidResponse, count, flag, text
from .base import BaseProvider

_REPUTATIONS = frozenset({"malicious", "suspicious", "known", "safe", "benign", "unknown"})
#: ``confidence`` and ``background_noise``; both may also be null.
_LEVELS = frozenset({"low", "medium", "high", "none"})
_SCORES = ("aggressiveness", "threat", "trust", "anomaly", "total")
_MAX_SCORE = 5
_MAX_NOISE_SCORE = 10
_MAX_LABELS = 30

_NO_RECORD = "CrowdSec has no record of this IP."


def _choice(value: Any, allowed: FrozenSet[str], field: str) -> str:
    label = value.strip().lower() if isinstance(value, str) else None
    if label not in allowed:
        raise InvalidResponse(f"{field} is missing or not a documented value")
    return label


def _level(value: Any, field: str) -> Optional[str]:
    return None if value is None else _choice(value, _LEVELS, field)


def _score(value: Any, maximum: int, field: str) -> Union[int, float, None]:
    """A number within ``[0, maximum]``, or ``None`` when null / left out."""
    if value is None:
        return None
    if (
        isinstance(value, bool) or not isinstance(value, (int, float))
        or not math.isfinite(value) or not 0 <= value <= maximum
    ):
        raise InvalidResponse(f"{field} is not a number from 0 to {maximum}")
    return int(value) if float(value).is_integer() else value


def _object(value: Any, field: str) -> Dict[str, Any]:
    """An object, ``{}`` when null / left out."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise InvalidResponse(f"{field} is not an object")
    return value


def _labels(value: Any, field: str) -> List[Dict[str, Optional[str]]]:
    """``[{name, label}]`` of a taxonomy list; ``[]`` when null / left out."""
    if value is None:
        return []
    if not isinstance(value, list) or not all(
        isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"]
        for item in value
    ):
        raise InvalidResponse(f"{field} is not a list of named items")
    return [
        {"name": text(item["name"], 64), "label": text(item.get("label"), 128)}
        for item in value[:_MAX_LABELS]
    ]


class CrowdSecProvider(BaseProvider):
    """CrowdSec CTI reputation provider."""

    SMOKE_URL = "https://cti.api.crowdsec.net/v2/smoke"

    SUPPORTED_IOC_TYPES: FrozenSet[IOCType] = frozenset([IOCType.IPV4, IOCType.IPV6])

    #: A retried request would be charged to the monthly quota again.
    HTTP_RETRIES = 0
    MONTHLY_QUOTA = True

    @property
    def name(self) -> str:
        return "CrowdSec"

    def _get_headers(self) -> Dict[str, str]:
        return {"x-api-key": self._api_key, "Accept": "application/json"}

    def lookup_ip(self, ip: str) -> ProviderResult:
        """Query CrowdSec for the reputation of *ip* (one request)."""
        result = self._request("GET", f"{self.SMOKE_URL}/{ip}")
        if result.status == ProviderStatus.NOT_FOUND:
            result.error = _NO_RECORD
            return result
        if not result.is_success():
            return result
        try:
            result.data = self._parse(result.data, ip)
        except InvalidResponse as exc:
            return self._invalid(result, str(exc))
        return result

    @staticmethod
    def _parse(raw: Dict[str, Any], ip: str) -> Dict[str, Any]:
        overall = _object(_object(raw.get("scores"), "scores").get("overall"), "scores.overall")
        labels = _object(raw.get("classifications"), "classifications")
        history = raw.get("history") if isinstance(raw.get("history"), dict) else {}
        location = raw.get("location") if isinstance(raw.get("location"), dict) else {}
        return {
            "ip": ip,
            "reputation": _choice(raw.get("reputation"), _REPUTATIONS, "reputation"),
            "confidence": _level(raw.get("confidence"), "confidence"),
            "background_noise": _level(raw.get("background_noise"), "background_noise"),
            "background_noise_score": _score(
                raw.get("background_noise_score"), _MAX_NOISE_SCORE, "background_noise_score"),
            "scores_overall": {
                key: _score(overall.get(key), _MAX_SCORE, f"scores.overall.{key}")
                for key in _SCORES
            },
            "behaviors": _labels(raw.get("behaviors"), "behaviors"),
            "false_positives": _labels(
                labels.get("false_positives"), "classifications.false_positives"),
            "classifications": _labels(
                labels.get("classifications"), "classifications.classifications"),
            "first_seen": text(history.get("first_seen"), 32),
            "last_seen": text(history.get("last_seen"), 32),
            # Documented, but not part of the published schema: may be absent.
            "proxy_or_vpn": flag(raw.get("proxy_or_vpn")),
            "as_name": text(raw.get("as_name")),
            "as_num": count(raw.get("as_num"), 2**32 - 1),
            "country": text(location.get("country"), 8),
        }
