"""
IOCs the caller's own cache can serve cost no IOC units; the server decides
that. Real service, cache and limiter; scripted providers, no network.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import ioc_enricher.enricher as enricher_mod
from ioc_enricher.enricher import IOCEnricher
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import ProviderResult, ProviderStatus
from ioc_enricher.utils.cache import Cache
from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.provider_credentials import own_key_namespace
from ioc_enricher.web.report_store import ReportStore
from ioc_enricher.web.service import EnrichmentService
from ioc_enricher.web.settings import WebSettings

from .conftest import _API_KEY

_KEY_2 = "second-client-" + "k" * 32
_BATCH, _ENRICH = "/api/v1/enrich/batch", "/api/v1/enrich"


class _VT:
    SUPPORTED_IOC_TYPES = frozenset({IOCType.IPV4})
    name = "VirusTotal"
    limited: set = set()
    calls: list = []

    def __init__(self, api_key, timeout=10):
        pass

    def supports(self, ioc_type):
        return ioc_type in self.SUPPORTED_IOC_TYPES

    def slot_state(self):
        return 0.0, False

    def lookup_ip(self, ip):
        _VT.calls.append(ip)
        if ip in _VT.limited:
            return ProviderResult(self.name, ProviderStatus.RATE_LIMITED, error="limit")
        return ProviderResult(self.name, ProviderStatus.SUCCESS,
                              data={"malicious_count": 0, "total_engines": 90})


class _Cfg:
    VIRUSTOTAL_API_KEY = "fake"
    ABUSEIPDB_API_KEY = SHODAN_API_KEY = OTX_API_KEY = GREYNOISE_API_KEY = ZEROBOUNCE_API_KEY = ""
    REQUEST_TIMEOUT = 5
    MAX_CONCURRENT_REQUESTS = 2
    IOC_DEADLINE_SECONDS = 10


@pytest.fixture()
def build(tmp_path, monkeypatch):
    monkeypatch.setattr(enricher_mod, "VirusTotalProvider", _VT)
    _VT.limited, _VT.calls = set(), []

    def make(*, per_minute=1000, daily=1000, batch_requests=1000, clock=None, deadline=None):
        enricher = IOCEnricher(config=_Cfg, ai_enabled=False,
                               cache=Cache(cache_dir=tmp_path / "cache", enabled=True))
        extra = {"clock": clock} if clock else {}
        service = EnrichmentService(enricher=enricher, report_store=ReportStore(tmp_path / "reports"),
                                    batch_deadline_seconds=deadline, **extra)
        app = create_app(WebSettings(
            rate_limit_per_minute=1000, batch_rate_limit_per_minute=batch_requests,
            ioc_rate_limit_per_minute=per_minute, daily_ioc_quota=daily,
            auth_enabled=True, api_keys=[_API_KEY, _KEY_2],
        ))
        app.dependency_overrides[get_enrichment_service] = lambda: service
        client = TestClient(app, raise_server_exceptions=False, headers={"X-API-Key": _API_KEY})
        client.enricher = enricher
        return client
    return make


def _ips(n, net="45.33.32"):
    return [f"{net}.{i}" for i in range(1, n + 1)]


def test_the_same_list_can_be_sent_again_and_is_completed(build):
    client = build(per_minute=5, daily=5)
    _VT.limited = set(_ips(5)[2:])
    first = client.post(_BATCH, json={"iocs": _ips(5)}).json()
    assert first["summary"]["completion"]["pending"] == 3
    assert first["results"][4]["completion"]["providers"][0]["reason"] == "minute_limit"
    assert first["results"][0]["completion"] is None

    _VT.limited = set()
    second = client.post(_BATCH, json={"iocs": _ips(5)})
    assert second.status_code == 200
    assert second.json()["summary"]["completion"]["pending"] == 0
    assert len(_VT.calls) == 5 + 3
    assert client.post(_ENRICH, json={"ioc": "45.33.32.1"}).status_code == 200
    assert client.post(_ENRICH, json={"ioc": "45.33.39.9"}).status_code == 429


def test_only_new_iocs_are_charged(build):
    client = build(per_minute=4)
    assert client.post(_BATCH, json={"iocs": _ips(3)}).status_code == 200
    assert client.post(_BATCH, json={"iocs": _ips(4)}).status_code == 200
    assert client.post(_BATCH, json={"iocs": _ips(5)}).status_code == 429


@pytest.mark.parametrize("url, body", [(_ENRICH, {"ioc": "45.33.32.1"}), (_BATCH, {"iocs": ["45.33.32.1"]})])
def test_a_fresh_lookup_is_charged_and_cached(build, url, body):
    client = build(per_minute=2)
    assert client.post(url, json={**body, "use_cache": False}).status_code == 200
    assert client.post(url, json=body).status_code == 200                       # cached: free
    assert len(_VT.calls) == 1
    assert client.post(url, json={**body, "use_cache": False}).status_code == 200
    assert client.post(url, json={**body, "use_cache": False}).status_code == 429


def test_another_clients_cache_gives_no_exemption(build):
    client = build(per_minute=1)
    assert client.post(_ENRICH, json={"ioc": "45.33.32.1"}).status_code == 200
    other = client.post(_ENRICH, json={"ioc": "45.33.32.1"}, headers={"X-API-Key": _KEY_2})
    assert other.status_code == 429


def test_the_client_cannot_claim_an_exemption(build):
    client = build()
    for field in ("completion", "cached", "free"):
        assert client.post(_ENRICH, json={"ioc": "45.33.32.1", field: True}).status_code == 422


def test_free_requests_still_count_as_requests(build):
    client = build(batch_requests=2)
    codes = [client.post(_BATCH, json={"iocs": _ips(1)}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_an_entry_lost_after_the_check_is_charged_or_refused(build, monkeypatch):
    client = build(per_minute=1)
    monkeypatch.setattr(client.enricher, "has_cached", lambda *a: True)
    single = client.post(_ENRICH, json={"ioc": "45.33.32.1"})
    assert single.status_code == 200                                            # charged late
    refused = client.post(_ENRICH, json={"ioc": "45.33.32.2"})
    assert refused.status_code == 429 and refused.json()["retry_after_seconds"] >= 1
    batch = client.post(_BATCH, json={"iocs": ["45.33.32.1", "45.33.32.3"]}).json()
    assert [r["ioc"] for r in batch["results"]] == ["45.33.32.1"]
    assert [e["error_type"] for e in batch["errors"]] == ["quota_exceeded"]
    assert _VT.calls == ["45.33.32.1"]


def test_free_iocs_are_not_refunded(build):
    now = [0.0]
    client = build(per_minute=4, clock=lambda: now[0], deadline=10)
    assert client.post(_BATCH, json={"iocs": _ips(3)}).status_code == 200
    real = client.enricher.enrich

    def slow(*args, **kwargs):
        now[0] += 100
        return real(*args, **kwargs)

    client.enricher.enrich = slow
    out = client.post(_BATCH, json={"iocs": _ips(3)}).json()
    assert out["summary"]["deadline_exceeded"] == 2
    client.enricher.enrich = real
    assert client.post(_BATCH, json={"iocs": _ips(2, "45.34.1")}).status_code == 429


@pytest.mark.parametrize("state, limited, text", [("pending", True, "VirusTotal bekleniyor")])
def test_reports_saved_early_say_what_is_missing(build, state, limited, text):
    client = build()
    _VT.limited = {"45.33.32.1"}
    ids = {}
    for fmt in ("json", "markdown"):
        body = client.post(_ENRICH, json={"ioc": "45.33.32.1", "save_report_format": fmt}).json()
        ids[fmt] = body["report_id"]
        assert body["completion"]["retry_after_seconds"] is not None
    saved = client.get(f"/api/v1/reports/{ids['json']}").json()["content"]["completion"]
    assert saved["state"] == state and saved["retry_after_seconds"] is None
    assert saved["providers"][0]["retry_after_seconds"] is None
    assert text in json.dumps(client.get(f"/api/v1/reports/{ids['markdown']}").json(), ensure_ascii=False)

    _VT.limited = set()
    done = client.post(_ENRICH, json={"ioc": "45.33.32.1", "save_report_format": "json"}).json()
    assert done["completion"] is None and done["report_id"] not in ids.values()


def test_the_everyday_view_and_report_carry_the_state(build):
    from ioc_enricher.models.result import Completion, ProviderCompletion
    from ioc_enricher.web.audience import EVERYDAY, everyday_markdown, shape_for_audience
    from ioc_enricher.web.mappers import to_enrichment_dto

    _VT.limited = {"45.33.32.1"}
    result = build().enricher.enrich("45.33.32.1")
    dto = shape_for_audience(to_enrichment_dto(result), EVERYDAY)
    assert dto.completion.state == "pending" and dto.risk.no_known_threat is not True
    assert "VirusTotal bekleniyor" in everyday_markdown(dto)
    result.completion = Completion("failed", False, None, [
        ProviderCompletion("VirusTotal", "failed", "attempts_exhausted", None, 3, 3)])
    assert "VirusTotal tamamlanamadı" in everyday_markdown(to_enrichment_dto(result))


def test_providers_report_their_pace(build):
    listed = {p["name"]: p["requests_per_minute"]
              for p in build().get("/api/v1/providers").json()["providers"]}
    assert listed["VirusTotal"] == 4 and listed["AbuseIPDB"] == 60
    assert listed["Groq (AI layer)"] is None


def test_a_replaced_key_starts_a_new_namespace():
    old = own_key_namespace(1, {"virustotal": b"\x01" * 12})
    assert old == own_key_namespace(1, {"virustotal": b"\x01" * 12})
    assert old != own_key_namespace(1, {"virustotal": b"\x02" * 12})
    assert old != own_key_namespace(2, {"virustotal": b"\x01" * 12})
