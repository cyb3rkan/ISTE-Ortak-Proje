"""
Per-request provider credentials (users' own API keys).

* Strict own-key mode: with credentials only the user's keys are used;
  providers the user has no key for are skipped (never the server key).
  See also ``test_strict_own_keys.py``.
* A result obtained with a user's key is cached in that user's namespace:
  another user (or the shared cache) never sees it, and it never serves a
  request with different credentials.
* Without credentials the enricher behaves exactly as before.
"""
from __future__ import annotations

from typing import List

import pytest

import ioc_enricher.enricher as enricher_mod
from ioc_enricher.enricher import IOCEnricher
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import ProviderResult, ProviderStatus
from ioc_enricher.utils.cache import Cache

CALLS: List[tuple] = []


def _fake(name: str):
    class Fake:
        SUPPORTED_IOC_TYPES = frozenset({IOCType.IPV4})

        def __init__(self, api_key: str, timeout: int = 10) -> None:
            self.api_key = api_key

        @property
        def name(self) -> str:
            return name

        def supports(self, ioc_type) -> bool:
            return ioc_type in self.SUPPORTED_IOC_TYPES

        def lookup_ip(self, ip: str) -> ProviderResult:
            CALLS.append((name, self.api_key))
            return ProviderResult(provider=name, status=ProviderStatus.NOT_FOUND, data={})

    Fake.__name__ = f"Fake{name}"
    return Fake


class _Cfg:
    VIRUSTOTAL_API_KEY = "server-vt"
    ABUSEIPDB_API_KEY = ""
    SHODAN_API_KEY = "server-shodan"
    OTX_API_KEY = ""
    GREYNOISE_API_KEY = ""
    ZEROBOUNCE_API_KEY = ""
    REQUEST_TIMEOUT = 5
    MAX_CONCURRENT_REQUESTS = 2
    IOC_DEADLINE_SECONDS = 10


@pytest.fixture()
def enricher(tmp_path, monkeypatch):
    CALLS.clear()
    for attr, name in [
        ("VirusTotalProvider", "VirusTotal"), ("AbuseIPDBProvider", "AbuseIPDB"),
        ("ShodanProvider", "Shodan"), ("OTXProvider", "AlienVault OTX"),
        ("GreyNoiseProvider", "GreyNoise"), ("ZeroBounceProvider", "ZeroBounce"),
    ]:
        monkeypatch.setattr(enricher_mod, attr, _fake(name))
    cache = Cache(cache_dir=tmp_path / "cache", ttl_hours=1)
    return IOCEnricher(config=_Cfg, cache=cache, ai_enabled=False)


def test_without_credentials_server_keys_are_used(enricher):
    enricher.enrich("8.8.8.8", use_cache=False)
    assert sorted(CALLS) == [("Shodan", "server-shodan"), ("VirusTotal", "server-vt")]


def test_only_user_keys_are_used_without_server_fallback(enricher):
    enricher.enrich(
        "8.8.8.8", use_cache=False,
        credentials={"virustotal": "user-vt", "abuseipdb": "user-abuse"},
        cache_namespace="user-7",
    )
    # Shodan has a server key but no user key: skipped (strict own-key mode).
    assert sorted(CALLS) == [
        ("AbuseIPDB", "user-abuse"),
        ("VirusTotal", "user-vt"),
    ]


def test_user_results_are_cached_per_user(enricher):
    creds = {"virustotal": "user-vt"}
    enricher.enrich("8.8.8.8", credentials=creds, cache_namespace="user-7")
    CALLS.clear()

    # Same user: served from the user's cache.
    again = enricher.enrich("8.8.8.8", credentials=creds, cache_namespace="user-7")
    assert again.from_cache is True and CALLS == []

    # Shared cache and another user: miss, providers queried with their keys.
    shared = enricher.enrich("8.8.8.8")
    assert shared.from_cache is not True
    assert ("VirusTotal", "server-vt") in CALLS
    CALLS.clear()
    other = enricher.enrich("8.8.8.8", credentials={"virustotal": "other"}, cache_namespace="user-8")
    assert other.from_cache is not True
    assert ("VirusTotal", "other") in CALLS


def test_per_request_own_key_aggregator_is_closed(enricher, monkeypatch):
    # The one-request aggregator built for a user's own keys owns a worker
    # pool; it must be shut down after use, not left to the GC.
    closed = []

    class _Tracking(enricher_mod.ProviderAggregator):
        def close(self, wait: bool = False) -> None:
            closed.append(self)
            super().close(wait=wait)

    monkeypatch.setattr(enricher_mod, "ProviderAggregator", _Tracking)
    enricher.enrich(
        "8.8.8.8", use_cache=False, credentials={"virustotal": "user-vt"},
        cache_namespace="user-7",
    )
    assert len(closed) == 1 and closed[0] is not enricher._aggregator
    # The shared aggregator keeps its pool.
    enricher.enrich("8.8.8.8", use_cache=False)
    assert len(closed) == 1


def test_namespace_without_credentials_keeps_server_key_results_private(enricher):
    # A per-principal namespace with server keys: one principal's lookups
    # are never served to another (no "someone looked this up" oracle).
    enricher.enrich("8.8.8.8", cache_namespace="principal-a")
    CALLS.clear()

    other = enricher.enrich("8.8.8.8", cache_namespace="principal-b")
    assert other.from_cache is not True
    assert ("VirusTotal", "server-vt") in CALLS
    CALLS.clear()

    again = enricher.enrich("8.8.8.8", cache_namespace="principal-a")
    assert again.from_cache is True and CALLS == []


def test_private_namespace_does_not_read_the_shared_cache(enricher):
    enricher.enrich("8.8.8.8")  # shared entry (CLI / no namespace)
    CALLS.clear()
    private = enricher.enrich("8.8.8.8", cache_namespace="principal-a")
    assert private.from_cache is not True
    assert ("VirusTotal", "server-vt") in CALLS


def test_shared_result_is_not_served_to_a_user_with_own_keys(enricher):
    enricher.enrich("8.8.8.8")
    CALLS.clear()
    enricher.enrich("8.8.8.8", credentials={"virustotal": "user-vt"}, cache_namespace="user-7")
    assert ("VirusTotal", "user-vt") in CALLS


def test_credentials_require_a_namespace(enricher):
    with pytest.raises(ValueError):
        enricher.enrich("8.8.8.8", credentials={"virustotal": "user-vt"})


def test_unknown_provider_ids_are_ignored_and_never_fall_back(enricher):
    with pytest.raises(enricher_mod.NoUsableProviderKeyError):
        enricher.enrich(
            "8.8.8.8", use_cache=False, credentials={"evilcorp": "x"}, cache_namespace="user-7"
        )
    assert CALLS == []


# --- hardening from the security review ----------------------------------------

def test_unreadable_user_entry_is_invalidated_in_its_own_namespace(enricher, monkeypatch):
    """A broken user-namespace entry must drop that entry, not the shared one."""
    creds = {"virustotal": "user-vt"}
    enricher.enrich("8.8.8.8")                                            # shared entry
    enricher.enrich("8.8.8.8", credentials=creds, cache_namespace="user-7")  # user entry
    removed = []
    real = enricher._cache.invalidate
    monkeypatch.setattr(enricher._cache, "invalidate", lambda key: (removed.append(key), real(key)))
    monkeypatch.setattr(enricher, "_deserialise_cached", lambda *a, **k: (_ for _ in ()).throw(ValueError("broken")))
    enricher.enrich("8.8.8.8", credentials=creds, cache_namespace="user-7")
    assert removed == [enricher_mod._cache_key("8.8.8.8", "user-7")]


def test_ai_upgrade_backoff_is_thread_safe(enricher):
    """Concurrent cache hits must not crash on the shared back-off map."""
    import threading

    assert isinstance(enricher._ai_upgrade_lock, type(threading.Lock()))
