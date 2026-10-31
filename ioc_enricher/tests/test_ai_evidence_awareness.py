"""
AI evidence awareness: the AI layer must know provider coverage and must not
turn missing evidence into a benign (or malicious) verdict.

No network: ``requests.post`` is replaced by a recording fake.
"""
from __future__ import annotations

import importlib
import json
from typing import Any, Dict

import pytest
import requests

from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import (
    ProviderResult,
    ProviderStatus,
    RiskLevel,
    RiskScore,
    ScoreBreakdown,
)

_AI_ENV_VARS = (
    "AI_PROVIDER", "AI_ENABLED", "GROQ_API_KEY", "GROQ_BASE_URL", "GROQ_MODEL",
    "GROQ_MAX_TOKENS", "GROQ_TEMPERATURE", "GROQ_TIMEOUT_SECONDS",
    "OPENAI_API_KEY",
)

_AI_JSON = json.dumps({
    "summary": "Özet", "analyst_note": "Not", "key_findings": ["Bulgu"],
    "prioritized_recommendations": [
        {"action": "Logları inceleyin.", "priority": "medium", "rationale": "Gerekçe"}
    ],
    "tags": [], "ai_confidence": 0.4, "requires_human_review": False,
    "why_malicious": [], "why_benign": ["Güçlü benign kanıt görülmedi."],
    "weak_signals": [],
})


class _Resp:
    status_code = 200

    def json(self) -> Any:
        return {
            "choices": [{"message": {"content": _AI_JSON}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        }


class _Post:
    def __init__(self) -> None:
        self.calls: list[Dict[str, Any]] = []

    def __call__(self, url: str, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        return _Resp()

    def prompts(self) -> tuple[str, str]:
        messages = self.calls[-1]["json"]["messages"]
        return messages[0]["content"], messages[1]["content"]


@pytest.fixture
def groq(monkeypatch):
    """Enabled Groq analyzer with a fake transport (dummy key, no network)."""
    for var in _AI_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")
    monkeypatch.setenv("AI_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-dummy")
    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)
    post = _Post()
    monkeypatch.setattr(requests, "post", post)
    analyzer = analyzer_mod.AIAnalyzer()
    assert analyzer.enabled
    return analyzer, post


def _ok(name: str, data: dict) -> ProviderResult:
    return ProviderResult(name, ProviderStatus.SUCCESS, data)


def _serialised(results: dict) -> dict:
    return {n: r.to_dict() for n, r in results.items()}


def _evidence_summary(user_prompt: str) -> dict:
    payload = json.loads(user_prompt.split("IOC Enrichment Data:\n", 1)[1])
    return payload["evidence_summary"]


# ---------------------------------------------------------------------------
# insufficient_data
# ---------------------------------------------------------------------------

class TestInsufficientData:

    def _run(self, groq, results, value="security@example.com", ioc_type=IOCType.EMAIL):
        analyzer, post = groq
        risk = RiskScorer().score(results, ioc_value=value, ioc_type=ioc_type)
        assert risk.evidence_status == "insufficient_data"
        return analyzer, post, risk, analyzer.analyse(value, ioc_type, _serialised(results), risk)

    def test_model_is_not_asked_to_judge_without_evidence(self, groq):
        _, post, _, out = self._run(groq, {})
        assert post.calls == []  # no LLM narrative over an empty evidence set
        assert out.ai_provider == "none"

    def test_output_makes_no_safety_or_malicious_claim(self, groq):
        _, _, _, out = self._run(groq, {
            "Shodan": ProviderResult("Shodan", ProviderStatus.ERROR, error="HTTP 403"),
        }, value="8.8.4.4", ioc_type=IOCType.IPV4)
        assert out.why_malicious == []
        assert out.requires_human_review is True
        text = " ".join([out.summary, *out.key_findings]).lower()
        assert "yetersiz veri" in text
        assert "güvenli olduğu anlamına gelmez" in text
        assert "çalıştırılmadı" in out.analyst_note.lower()
        assert "kapalı veya erişilemiyor" not in out.analyst_note.lower()

    def test_prompt_never_labels_missing_data_as_benign(self, groq):
        analyzer, _, risk, _ = self._run(groq, {})
        prompt = analyzer._build_prompt(
            "security@example.com", IOCType.EMAIL, {}, risk, []
        )
        summary = _evidence_summary(prompt)
        assert summary["operational_context"] == "insufficient_data"
        assert summary["evidence_status"] == "insufficient_data"
        assert "not evidence of benignness" in summary["evidence_interpretation"]


# ---------------------------------------------------------------------------
# partial coverage
# ---------------------------------------------------------------------------

def test_partial_coverage_is_passed_to_the_model(groq):
    analyzer, post = groq
    results = {
        "VirusTotal": _ok("VirusTotal", {"malicious_count": 13, "total_engines": 92}),
        "AbuseIPDB": _ok("AbuseIPDB", {"abuse_confidence_score": 100, "is_tor": True}),
        "Shodan": ProviderResult("Shodan", ProviderStatus.ERROR, error="HTTP 403"),
    }
    risk = RiskScorer().score(results, ioc_value="185.220.101.1", ioc_type=IOCType.IPV4)
    out = analyzer.analyse("185.220.101.1", IOCType.IPV4, _serialised(results), risk)

    assert len(post.calls) == 1
    system, user = post.prompts()
    summary = _evidence_summary(user)
    assert summary["evidence_status"] == "partial"
    assert summary["provider_coverage"] == {
        "queried": 3, "responded": 2, "failed": 1, "not_found": 0,
    }
    assert summary["unavailable_providers"] == ["Shodan"]
    assert "Shodan" in summary["evidence_interpretation"]
    assert "evidence_status" in system and "insufficient_data" in system
    # Output schema unchanged: parsed AI narrative, provider recorded.
    assert out.ai_provider == "groq"
    assert out.summary == "Özet"


# ---------------------------------------------------------------------------
# normal coverage
# ---------------------------------------------------------------------------

def test_clean_complete_coverage_is_no_malicious_evidence_not_benign(groq):
    analyzer, post = groq
    results = {"VirusTotal": _ok("VirusTotal", {"malicious_count": 0, "total_engines": 90})}
    risk = RiskScorer().score(results, ioc_value="8.8.8.8", ioc_type=IOCType.IPV4)
    assert risk.evidence_status == "complete"
    analyzer.analyse("8.8.8.8", IOCType.IPV4, _serialised(results), risk)

    summary = _evidence_summary(post.prompts()[1])
    assert summary["evidence_status"] == "complete"
    assert summary["unavailable_providers"] == []
    assert summary["operational_context"] == "no_malicious_evidence"


def test_legacy_risk_without_coverage_still_calls_ai(groq):
    analyzer, post = groq
    legacy = RiskScore(score=42, level=RiskLevel.MEDIUM, breakdown=ScoreBreakdown(),
                       reasons=["one source"], evidence_strength="moderate")
    out = analyzer.analyse("1.2.3.4", IOCType.IPV4, {}, legacy)
    assert len(post.calls) == 1
    assert _evidence_summary(post.prompts()[1])["evidence_status"] == "unknown"
    assert out.ai_provider == "groq"
