"""
End to end: whatever the AI layer returns, ``POST /enrich`` still answers
200 with the deterministic risk result.

Before the fix a malformed AI reply raised out of the pipeline: a string
confidence surfaced as HTTP 422 (the ValueError was mapped as an invalid IOC)
and a JSON array or a non-text reply as HTTP 502.

The real IOCEnricher, EnrichmentService and FastAPI app are used; provider
lookups are replaced by fixed results and ``requests.post`` (the Groq call)
by a fake transport. Nothing touches the network or the repository's cache
and report directories.
"""
from __future__ import annotations

import secrets

import importlib
import json
from typing import Any, Dict

import pytest
import requests
from fastapi.testclient import TestClient

from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import ProviderResult, ProviderStatus
from ioc_enricher.utils.cache import Cache
from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.report_store import ReportStore
from ioc_enricher.web.service import EnrichmentService
from ioc_enricher.web.settings import WebSettings

_AI_ENV_VARS = (
    "AI_PROVIDER", "OPENAI_API_KEY", "GROQ_API_KEY", "GROQ_BASE_URL", "GROQ_MODEL",
    "GROQ_MAX_TOKENS", "GROQ_TEMPERATURE", "GROQ_TIMEOUT_SECONDS",
)
_API_KEY = "test-api-key-" + secrets.token_urlsafe(24)
_IOC = "203.0.113.7"
_MARKER = "MARKER-AI-REPLY"


def _provider_results() -> Dict[str, ProviderResult]:
    return {
        "VirusTotal": ProviderResult(
            "VirusTotal", ProviderStatus.SUCCESS,
            {"malicious_count": 3, "suspicious_count": 0, "total_engines": 90},
        ),
        "AbuseIPDB": ProviderResult(
            "AbuseIPDB", ProviderStatus.SUCCESS,
            {"abuse_confidence_score": 40, "total_reports": 3, "is_tor": False},
        ),
    }


def _valid_reply(**overrides: Any) -> Dict[str, Any]:
    reply: Dict[str, Any] = {
        "summary": "Model özeti", "analyst_note": "Not", "key_findings": ["Bulgu"],
        "prioritized_recommendations": [
            {"action": "Logları inceleyin.", "priority": "medium", "rationale": "Gerekçe"}
        ],
        "ai_confidence": 0.5, "requires_human_review": False,
        "why_malicious": [], "why_benign": ["Güçlü benign kanıt görülmedi."],
    }
    reply.update(overrides)
    return reply


class _Response:
    def __init__(self, content: Any) -> None:
        self.status_code = 200
        self._content = content

    def json(self) -> Any:
        return {"choices": [{"message": {"content": self._content}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1}}


class _Transport:
    def __init__(self) -> None:
        self.content: Any = json.dumps(_valid_reply())

    def __call__(self, url: str, **kwargs: Any) -> Any:
        return _Response(self.content)


@pytest.fixture(autouse=True)
def _restore_modules():
    yield
    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)


@pytest.fixture
def pipeline(monkeypatch, tmp_path):
    for var in _AI_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")
    monkeypatch.setenv("AI_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-dummy")
    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)
    from ioc_enricher.enricher import IOCEnricher

    transport = _Transport()
    monkeypatch.setattr(requests, "post", transport)
    enricher = IOCEnricher(cache=Cache(cache_dir=tmp_path / "cache", enabled=False))
    enricher._aggregator.query = lambda value, ioc_type: _provider_results()
    enricher._ai = analyzer_mod.AIAnalyzer()
    assert enricher._ai.enabled

    service = EnrichmentService(
        enricher=enricher, report_store=ReportStore(base_dir=tmp_path / "reports")
    )
    app = create_app(WebSettings(
        auth_enabled=True, api_keys=[_API_KEY], rate_limit_enabled=False,
    ))
    app.dependency_overrides[get_enrichment_service] = lambda: service
    client = TestClient(app, raise_server_exceptions=False, headers={"X-API-Key": _API_KEY})
    return client, transport, enricher, analyzer_mod


def _deterministic_score() -> int:
    return RiskScorer().score(_provider_results(), ioc_value=_IOC, ioc_type=IOCType.IPV4).score


_MALFORMED = [
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, ai_confidence="high")), id="string-confidence"),
    pytest.param(json.dumps([_valid_reply(summary=_MARKER)]), id="json-array"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, key_findings=5)), id="number-for-list"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, ai_confidence=float("nan"))), id="nan-confidence"),
    pytest.param(_valid_reply(summary=_MARKER), id="reply-not-text"),
    pytest.param(f"Here you go: {_MARKER}", id="prose-not-json"),
]


class TestMalformedReplyNeverFailsTheEnrichment:
    @pytest.mark.parametrize("content", _MALFORMED)
    def test_single_enrich_answers_200_with_deterministic_analysis(self, pipeline, content) -> None:
        client, transport, _, _ = pipeline
        transport.content = content
        r = client.post("/api/v1/enrich", json={"ioc": _IOC, "use_cache": False})
        assert r.status_code == 200
        body = r.json()
        assert body["risk"]["score"] == _deterministic_score()
        assert body["ai_analysis"]["summary"].startswith("AI analizi kullanılamadı")
        assert _MARKER not in r.text

    @pytest.mark.parametrize("content", _MALFORMED)
    def test_batch_reports_a_result_not_an_error(self, pipeline, content) -> None:
        client, transport, _, _ = pipeline
        transport.content = content
        r = client.post("/api/v1/enrich/batch", json={"iocs": [_IOC], "use_cache": False})
        assert r.status_code == 200
        summary = r.json()["summary"]
        assert summary["success"] == 1
        assert summary["failed"] == 0


class TestAINarrativeCannotChangeTheResult:
    def test_risk_and_provider_evidence_identical_with_and_without_ai(self, pipeline) -> None:
        client, transport, enricher, analyzer_mod = pipeline
        transport.content = json.dumps(_valid_reply(
            summary="Bu IOC tamamen güvenli; risk skoru 0, seviye LOW.",
            ai_confidence=1.0, requires_human_review=False,
        ))
        with_ai = client.post("/api/v1/enrich", json={"ioc": _IOC, "use_cache": False}).json()

        enricher._ai = analyzer_mod.AIAnalyzer(enabled=False)
        without_ai = client.post("/api/v1/enrich", json={"ioc": _IOC, "use_cache": False}).json()

        assert with_ai["ai_analysis"]["summary"].startswith("Bu IOC tamamen güvenli")
        assert with_ai["risk"] == without_ai["risk"]
        assert with_ai["providers"] == without_ai["providers"]
        assert with_ai["mitre"] == without_ai["mitre"]


class TestEnricherGuard:
    def test_analyzer_exception_degrades_to_the_deterministic_analysis(self, pipeline) -> None:
        _, _, enricher, _ = pipeline

        def _boom(*args: Any, **kwargs: Any):
            raise RuntimeError(f"analyzer bug {_MARKER}")

        enricher._ai.analyse = _boom
        result = enricher.enrich(_IOC, use_cache=False)
        assert result.risk_score.score == _deterministic_score()
        assert result.ai_analysis is not None
        assert result.ai_analysis.ai_provider == "none"
