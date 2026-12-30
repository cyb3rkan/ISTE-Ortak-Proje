"""
Tests for the Turkish-language directives and fallback localisation in the
AI analyzer layer.

Covered:
    * System prompt contains explicit Turkish language directives.
    * System prompt preserves technical-term allowlist guidance.
    * Offline fallback (no AI configured) produces Turkish summary /
      analyst_note / recommendations / why_benign.
    * EICAR fallback is Turkish but keeps technical terms (EICAR, AV/EDR,
      detection pipeline, AV engine).
    * Groq HTTP 401 + connection timeout both degrade to the Turkish
      offline fallback (no English string leaks through).
    * A Turkish Groq response parses without errors and surfaces the
      content verbatim.

These tests never make a real network call — ``requests.post`` is
monkeypatched with a fake that records how it was called.
"""
from __future__ import annotations

import importlib
from typing import Any, Dict

import pytest
import requests

from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import RiskLevel, RiskScore, ScoreBreakdown


# ---------------------------------------------------------------------------
# Test helpers — mirror test_ai_provider.py so the env is fully isolated.
# ---------------------------------------------------------------------------

_AI_ENV_VARS = (
    "AI_PROVIDER",
    "OPENAI_API_KEY", "OPENAI_MODEL",
    "GROQ_API_KEY", "GROQ_BASE_URL", "GROQ_MODEL",
    "GROQ_MAX_TOKENS", "GROQ_TEMPERATURE", "GROQ_TIMEOUT_SECONDS",
)


def _fresh_config(monkeypatch: pytest.MonkeyPatch, **env: str):
    for var in _AI_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    # Never let the host's real .env re-populate the cleared vars on reload.
    monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")

    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    return config_mod.Config


def _reload_analyzer():
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)
    return analyzer_mod


class _FakeResponse:
    def __init__(self, status_code: int = 200, json_body: Any = None) -> None:
        self.status_code = status_code
        self._json_body = json_body if json_body is not None else {}

    def json(self) -> Any:
        return self._json_body


class _FakePost:
    def __init__(self, response: Any = None) -> None:
        self.calls: list[Dict[str, Any]] = []
        self._response = response

    def __call__(self, url: str, **kwargs: Any) -> Any:
        self.calls.append({"url": url, **kwargs})
        resp = self._response
        if isinstance(resp, Exception):
            raise resp
        if resp is None:
            return _FakeResponse()
        return resp


@pytest.fixture(autouse=True)
def _restore_modules():
    yield
    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)


def _risk(score: int = 42, level: RiskLevel = RiskLevel.MEDIUM, **extras) -> RiskScore:
    return RiskScore(
        score=score,
        level=level,
        breakdown=ScoreBreakdown(),
        reasons=extras.get("reasons", ["one source flagged the indicator"]),
        active_data_points=["virustotal.malicious"],
        detection_confidence=extras.get("detection_confidence", 0.5),
        evidence_strength=extras.get("evidence_strength"),
        is_known_test_file=extras.get("is_known_test_file", False),
        test_file_family=extras.get("test_file_family"),
        operational_risk_note=extras.get("operational_risk_note"),
        url_pattern_signals=extras.get("url_pattern_signals", []),
        suspicious_categories=extras.get("suspicious_categories", []),
    )


# ---------------------------------------------------------------------------
# System prompt — Turkish directives
# ---------------------------------------------------------------------------

class TestSystemPromptTurkishDirectives:
    """The AI system prompt must instruct the model to answer in Turkish
    while preserving the technical-term allowlist."""

    def test_prompt_requires_turkish_output(self, monkeypatch):
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()
        prompt = analyzer_mod._SYSTEM_PROMPT
        # Explicit Turkish-output directive.
        assert "Türkçe" in prompt
        # The header line for the language block.
        assert "LANGUAGE" in prompt or "Türkçe çıktı zorunlu" in prompt
        # Field-level guidance lists key user-facing fields.
        for field in ("summary", "analyst_note", "key_findings",
                      "recommendations", "why_benign", "weak_signals"):
            assert field in prompt

    def test_prompt_preserves_technical_terms(self, monkeypatch):
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()
        prompt = analyzer_mod._SYSTEM_PROMPT
        # The allowlist of technical terms that stay in English.
        for term in ("IOC", "URL", "domain", "C2", "MITRE",
                     "VirusTotal", "OTX", "CrowdSec", "AbuseIPDB",
                     "EICAR", "payload", "detection ratio"):
            assert term in prompt, f"missing technical term in prompt: {term}"

    def test_prompt_keeps_risk_levels_uppercase(self, monkeypatch):
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()
        prompt = analyzer_mod._SYSTEM_PROMPT
        assert "LOW" in prompt
        assert "MEDIUM" in prompt
        assert "HIGH" in prompt
        assert "CRITICAL" in prompt

    def test_prompt_eicar_section_is_turkish(self, monkeypatch):
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()
        prompt = analyzer_mod._SYSTEM_PROMPT
        # EICAR section heading and its Turkish copy.
        assert "test dosyaları" in prompt
        assert "test file" in prompt   # technical term kept
        # No panic vocabulary.
        assert "outbreak" not in prompt or "Panik dili" in prompt

    def test_prompt_bans_single_source_for_multi_signal_cases(self, monkeypatch):
        """The prompt must instruct the AI to NOT label phishing/fraud +
        VT + OTX as single_source / weak_evidence."""
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()
        prompt = analyzer_mod._SYSTEM_PROMPT
        assert "Çoklu sinyal ayrımı" in prompt
        assert "single_source" in prompt
        assert "malicious" in prompt and "suspicious" in prompt
        # Sinkhole guardrail.
        assert "sinkhole" in prompt.lower()
        # Containment guardrail.
        assert "containment" in prompt.lower() or "isolate" in prompt.lower()


# ---------------------------------------------------------------------------
# Offline fallback — Turkish copy
# ---------------------------------------------------------------------------

class TestOfflineFallbackTurkish:
    """When AI is disabled, the offline AIAnalysis must be in Turkish."""

    def test_disabled_layer_returns_turkish_summary(self, monkeypatch):
        _fresh_config(monkeypatch)  # no GROQ_API_KEY → disabled
        analyzer_mod = _reload_analyzer()
        ai = analyzer_mod.AIAnalyzer()
        assert ai.enabled is False

        result = ai.analyse(
            ioc_value="http://example.com/foo",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=_risk(score=40, level=RiskLevel.MEDIUM),
        )
        assert result is not None
        # Turkish summary phrasing.
        assert "Deterministic skor" in result.summary
        # Analyst note also Turkish.
        assert "manuel" in result.analyst_note.lower()
        # why_benign is one Turkish sentence about the evidence.
        assert any("benign kanıt" in line for line in result.why_benign)
        # The AI was not asked, so the text does not mention it.
        assert "AI" not in " ".join([result.summary, result.analyst_note, *result.why_benign])
        # No leftover English boilerplate.
        joined = " ".join(
            [result.summary, result.analyst_note, *result.why_benign,
             *result.recommendations]
        )
        assert "AI analysis unavailable" not in joined
        assert "AI layer is disabled or unreachable" not in joined
        assert "No AI analysis available" not in joined

    def test_disabled_fallback_recommendations_are_turkish(self, monkeypatch):
        _fresh_config(monkeypatch)
        analyzer_mod = _reload_analyzer()
        ai = analyzer_mod.AIAnalyzer()
        result = ai.analyse(
            ioc_value="http://example.com/foo",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=_risk(reasons=[]),  # forces the fallback rec
        )
        assert any(
            "manuel" in r.lower() or "incele" in r.lower()
            for r in result.recommendations
        )
        # No English fallback rationale.
        for rec in result.prioritized_recommendations:
            assert "Derived from deterministic scoring rules" not in rec.rationale
            assert "deterministic scoring" in rec.rationale.lower()

    def test_low_score_suspicious_url_pattern_adds_review_recommendation(self, monkeypatch):
        """LOW score + script_payload URL pattern must surface a Turkish
        'fresh scan + manuel analyst review' recommendation."""
        _fresh_config(monkeypatch)
        analyzer_mod = _reload_analyzer()
        ai = analyzer_mod.AIAnalyzer()
        result = ai.analyse(
            ioc_value="http://203.0.113.1/bin.sh",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=_risk(
                score=15,
                level=RiskLevel.LOW,
                url_pattern_signals=[
                    "ip_based_url", "script_payload", "suspicious_path"
                ],
            ),
        )
        joined_actions = " ".join(r.action for r in result.prioritized_recommendations)
        assert "URL pattern şüpheli" in joined_actions
        assert "Fresh scan" in joined_actions
        assert "manuel analyst review" in joined_actions

    def test_multi_signal_url_uses_soc_template_recommendations(self, monkeypatch):
        """MEDIUM URL with phishing_fraud_plus_vt_floor must emit the
        three Turkish SOC template recommendations and an even-tempered
        why_benign — not the raw reasons echo."""
        _fresh_config(monkeypatch)
        analyzer_mod = _reload_analyzer()
        ai = analyzer_mod.AIAnalyzer()
        risk = RiskScore(
            score=55,
            level=RiskLevel.MEDIUM,
            breakdown=ScoreBreakdown(),
            reasons=["phishing/fraud category corroborated"],
            evidence_strength="moderate",
            applied_floors=[
                "phishing_fraud_plus_vt_floor",
                "phishing_fraud_category",
                "otx_pulses_corroboration",
            ],
        )
        result = ai.analyse(
            ioc_value="https://zoom.web-interviews.live/download.php",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=risk,
        )
        actions = " ".join(r.action for r in result.prioritized_recommendations)
        assert "proxy logları" in actions
        assert "endpoint telemetry" in actions
        assert "block veya alert" in actions
        # Even-tempered why_benign mentions false positive without claiming benign.
        assert any(
            "false positive" in line.lower() for line in result.why_benign
        )
        # No sinkhole default in this template.
        assert "sinkhole" not in actions.lower()
        # No mass-quarantine / containment by default at MEDIUM.
        assert "karantina" not in actions.lower()
        assert "isolation" not in actions.lower()

    def test_benign_host_does_not_add_suspicious_review_recommendation(self, monkeypatch):
        _fresh_config(monkeypatch)
        analyzer_mod = _reload_analyzer()
        ai = analyzer_mod.AIAnalyzer()
        result = ai.analyse(
            ioc_value="https://github.com/",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=_risk(
                score=5,
                level=RiskLevel.LOW,
                url_pattern_signals=["benign_host"],
            ),
        )
        joined_actions = " ".join(r.action for r in result.prioritized_recommendations)
        assert "URL pattern şüpheli" not in joined_actions


class TestEicarFallbackTurkish:
    """The EICAR branch of the offline fallback must be Turkish but keep
    the EICAR / AV/EDR / detection pipeline technical terms."""

    def test_eicar_summary_is_turkish_with_terms(self, monkeypatch):
        _fresh_config(monkeypatch)
        analyzer_mod = _reload_analyzer()
        ai = analyzer_mod.AIAnalyzer()
        result = ai.analyse(
            ioc_value="44d88612fea8a8f36de82e1278abb02f",
            ioc_type=IOCType.MD5,
            provider_results={},
            risk_score=_risk(
                score=85,
                level=RiskLevel.CRITICAL,
                is_known_test_file=True,
                test_file_family="EICAR",
            ),
        )
        # EICAR + AV/EDR + detection pipeline must survive Turkish localisation.
        assert "EICAR" in result.summary
        assert "anti-malware test file" in result.summary
        assert "tasarım gereği güvenlidir" in result.summary.lower()
        assert "AV/EDR" in result.summary
        assert "detection pipeline" in result.summary
        # No English-only sentence templates.
        assert "It is safe by design" not in result.summary
        assert "matches the" not in result.summary
        # Recommendations are Turkish.
        joined = " ".join(r.action for r in result.prioritized_recommendations)
        assert "security testing" in joined  # technical term kept
        assert "doğrula" in joined.lower() or "incele" in joined.lower()
        # No mass-quarantine panic copy.
        assert "blanket" not in joined.lower()
        # why_benign is Turkish.
        assert any("zararsız" in line.lower() for line in result.why_benign)


# ---------------------------------------------------------------------------
# Groq HTTP error degradation → Turkish fallback
# ---------------------------------------------------------------------------

class TestGroqErrorFallbackTurkish:
    """HTTP 401 / timeout / connection error must drop us into the Turkish
    fallback, not surface English error templates."""

    def test_http_401_returns_turkish_offline_fallback(self, monkeypatch):
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()

        fake = _FakePost(response=_FakeResponse(status_code=401, json_body={}))
        monkeypatch.setattr(requests, "post", fake)

        ai = analyzer_mod.AIAnalyzer()
        assert ai.enabled is True
        result = ai.analyse(
            ioc_value="http://203.0.113.5/bin.sh",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=_risk(score=30, level=RiskLevel.MEDIUM),
        )
        assert fake.calls, "Groq should have been called"
        assert "AI analizi kullanılamadı" in result.summary
        assert "AI analysis unavailable" not in result.summary
        # Audit trail is still attached (model name only — no key).
        assert result.audit_trail is not None
        assert result.audit_trail.model

    def test_timeout_returns_turkish_offline_fallback(self, monkeypatch):
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()

        fake = _FakePost(response=requests.exceptions.Timeout("timed out"))
        monkeypatch.setattr(requests, "post", fake)

        ai = analyzer_mod.AIAnalyzer()
        result = ai.analyse(
            ioc_value="http://203.0.113.5/bin.sh",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=_risk(score=30),
        )
        assert "AI analizi kullanılamadı" in result.summary
        # Make sure no Groq internal error string leaks.
        assert "timed out" not in result.summary

    def test_connection_error_returns_turkish_offline_fallback(self, monkeypatch):
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()

        fake = _FakePost(
            response=requests.exceptions.ConnectionError("refused"),
        )
        monkeypatch.setattr(requests, "post", fake)

        ai = analyzer_mod.AIAnalyzer()
        result = ai.analyse(
            ioc_value="http://203.0.113.5/bin.sh",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=_risk(score=30),
        )
        assert "AI analizi kullanılamadı" in result.summary


# ---------------------------------------------------------------------------
# Turkish Groq response — parsing must stay intact
# ---------------------------------------------------------------------------

class TestTurkishGroqResponseParse:
    """A Groq response that is itself in Turkish must parse cleanly and
    the Turkish content must reach the AIAnalysis object verbatim."""

    def test_turkish_response_parses(self, monkeypatch):
        _fresh_config(monkeypatch, GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()

        # Use a JSON body that contains Turkish copy in every user-facing
        # field. The Diacritics must survive both the HTTP layer (which we
        # mock here) and the parsing layer.
        turkish_payload = {
            "summary": (
                "Bu URL, IP tabanlı host ve non-standard port üzerinden "
                "/bin.sh script payload sunuyor. VirusTotal üzerinde 11/92 "
                "engine malicious işaretlemiş; bu sonuç LOW olarak ele "
                "alınmamalı, en az MEDIUM seviyede incelenmelidir."
            ),
            "analyst_note": (
                "URLhaus-like payload pattern + provider corroboration "
                "mevcut; SOC tarafı için endpoint telemetry üzerinden "
                "doğrulama önerilir."
            ),
            "key_findings": [
                "IP tabanlı URL, non-standard port",
                "VirusTotal 11/92 malicious detection",
                "known infection source category mevcut",
            ],
            "prioritized_recommendations": [
                {
                    "action": (
                        "URL'nin nerede gözlendiğini endpoint telemetry "
                        "üzerinden doğrulayın."
                    ),
                    "priority": "high",
                    "rationale": (
                        "Bağlam olmadan block kararı false positive riski "
                        "taşır."
                    ),
                },
            ],
            "tags": ["malware", "urlhaus_like", "payload"],
            "ai_confidence": 0.7,
            "requires_human_review": False,
            "why_malicious": [
                "VirusTotal 11/92 detection",
                "Dr.Web kategorisinde known infection source etiketi",
            ],
            "why_benign": ["Güçlü benign kanıt görülmedi."],
            "weak_signals": [
                {
                    "message": (
                        "OTX yalnızca tek pulse rapor ediyor; tek başına "
                        "HIGH'a yetmez."
                    ),
                    "signal_type": "single_source",
                },
            ],
            "interpreted_fields": ["VirusTotal.malicious_count"],
            "skipped_fields": [],
        }

        import json as _json
        body = {
            "choices": [{"message": {"content": _json.dumps(turkish_payload)}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 80},
        }

        fake = _FakePost(response=_FakeResponse(status_code=200, json_body=body))
        monkeypatch.setattr(requests, "post", fake)

        ai = analyzer_mod.AIAnalyzer()
        result = ai.analyse(
            ioc_value="http://125.41.7.180:43429/bin.sh",
            ioc_type=IOCType.URL,
            provider_results={},
            risk_score=_risk(
                score=65, level=RiskLevel.HIGH,
                evidence_strength="moderate",
                url_pattern_signals=[
                    "ip_based_url", "non_standard_port",
                    "script_payload", "suspicious_path",
                ],
                suspicious_categories=["known infection source"],
            ),
        )

        # Turkish diacritics survive end-to-end.
        assert "IP tabanlı host" in result.summary
        assert "MEDIUM" in result.summary
        assert "URLhaus" in result.analyst_note
        assert result.tags == ["malware", "urlhaus_like", "payload"]
        assert any("Güçlü benign" in line for line in result.why_benign)
        # weak_signal message Turkish + signal_type preserved.
        assert result.weak_signals[0].signal_type == "single_source"
        assert "OTX" in result.weak_signals[0].message
