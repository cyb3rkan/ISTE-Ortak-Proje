"""
Strict own-key mode in the enricher.

Given *credentials* (a signed-in user's verified keys), only those keys are
used: a provider the user has no key for is skipped, never served by the
server key. When none of the user's keys supports the indicator's type the
enrichment is refused with a clear message instead of an empty "0 / LOW"
result — the service turns it into a validation error (422 / a batch item's
``validation_error``).

Without credentials (CLI, API-key clients) the server keys are used as before.
"""
from __future__ import annotations

from typing import List

import pytest

import ioc_enricher.enricher as enricher_mod
from ioc_enricher.enricher import IOCEnricher, NoUsableProviderKeyError
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import ProviderResult, ProviderStatus
from ioc_enricher.utils.cache import Cache
from ioc_enricher.web.schemas import EnrichRequest
from ioc_enricher.web.service import EnrichmentService, ValidationError

CALLS: List[tuple] = []

_IP = frozenset({IOCType.IPV4, IOCType.IPV6})


def _fake(name: str, types):
    class Fake:
        SUPPORTED_IOC_TYPES = frozenset(types)

        def __init__(self, api_key: str, timeout: int = 10) -> None:
            self.api_key = api_key

        @property
        def name(self) -> str:
            return name

        def supports(self, ioc_type) -> bool:
            return ioc_type in self.SUPPORTED_IOC_TYPES

        def _lookup(self, value: str) -> ProviderResult:
            CALLS.append((name, self.api_key))
            return ProviderResult(provider=name, status=ProviderStatus.NOT_FOUND, data={})

        lookup_ip = lookup_domain = lookup_email = _lookup

    Fake.__name__ = f"Fake{name}"
    return Fake


class _Cfg:
    VIRUSTOTAL_API_KEY = "server-vt"
    ABUSEIPDB_API_KEY = "server-abuse"
    SHODAN_API_KEY = "server-shodan"
    OTX_API_KEY = ""
    GREYNOISE_API_KEY = ""
    ZEROBOUNCE_API_KEY = "server-zb"
    REQUEST_TIMEOUT = 5
    MAX_CONCURRENT_REQUESTS = 2
    IOC_DEADLINE_SECONDS = 10


@pytest.fixture()
def enricher(tmp_path, monkeypatch):
    CALLS.clear()
    for attr, name, types in [
        ("VirusTotalProvider", "VirusTotal", _IP | {IOCType.DOMAIN}),
        ("AbuseIPDBProvider", "AbuseIPDB", _IP),
        ("ShodanProvider", "Shodan", _IP | {IOCType.DOMAIN}),
        ("OTXProvider", "AlienVault OTX", _IP | {IOCType.DOMAIN}),
        ("GreyNoiseProvider", "GreyNoise", _IP),
        ("ZeroBounceProvider", "ZeroBounce", {IOCType.EMAIL}),
    ]:
        monkeypatch.setattr(enricher_mod, attr, _fake(name, types))
    cache = Cache(cache_dir=tmp_path / "cache", ttl_hours=1)
    return IOCEnricher(config=_Cfg, cache=cache, ai_enabled=False)


def test_only_the_users_keys_are_used(enricher):
    enricher.enrich(
        "8.8.8.8", use_cache=False,
        credentials={"virustotal": "user-vt"}, cache_namespace="user-7-a",
    )
    assert CALLS == [("VirusTotal", "user-vt")]


def test_no_server_key_fills_a_missing_user_key(enricher):
    enricher.enrich(
        "8.8.8.8", use_cache=False,
        credentials={"virustotal": "user-vt", "abuseipdb": "user-abuse"},
        cache_namespace="user-7-a",
    )
    assert sorted(CALLS) == [("AbuseIPDB", "user-abuse"), ("VirusTotal", "user-vt")]
    assert not any(key.startswith("server-") for _, key in CALLS)


def test_no_key_for_the_ioc_type_is_refused(enricher):
    with pytest.raises(NoUsableProviderKeyError) as info:
        enricher.enrich(
            "8.8.8.8", use_cache=False,
            credentials={"zerobounce": "user-zb"}, cache_namespace="user-7-a",
        )
    assert CALLS == []
    message = str(info.value)
    assert "doğrulanmış" in message and "ipv4" in message
    # Names the providers that would support it.
    assert "VirusTotal" in message and "AbuseIPDB" in message
    assert "ZeroBounce" not in message


def test_refusal_is_a_value_error(enricher):
    assert issubclass(NoUsableProviderKeyError, ValueError)


def test_unknown_provider_ids_never_fall_back_to_the_server(enricher):
    with pytest.raises(NoUsableProviderKeyError):
        enricher.enrich(
            "8.8.8.8", use_cache=False,
            credentials={"evilcorp": "x"}, cache_namespace="user-7-a",
        )
    assert CALLS == []


def test_a_key_for_another_type_is_used_for_its_type(enricher):
    enricher.enrich(
        "user@example.org", use_cache=False,
        credentials={"zerobounce": "user-zb", "virustotal": "user-vt"},
        cache_namespace="user-7-a",
    )
    assert CALLS == [("ZeroBounce", "user-zb")]


def test_without_credentials_the_server_keys_are_used(enricher):
    enricher.enrich("8.8.8.8", use_cache=False)
    assert sorted(CALLS) == [
        ("AbuseIPDB", "server-abuse"), ("Shodan", "server-shodan"), ("VirusTotal", "server-vt"),
    ]


def test_service_reports_the_refusal_as_a_validation_error(enricher):
    service = EnrichmentService(enricher=enricher)
    with pytest.raises(ValidationError) as info:
        service.enrich_single(
            EnrichRequest(ioc="8.8.8.8"),
            credentials={"zerobounce": "user-zb"}, cache_namespace="user-7-a",
        )
    message = str(info.value)
    assert "doğrulanmış" in message and "API Key'lerim" in message
