"""
Tests for the Groq-only AI provider layer (ioc_enricher.core.analyzer).

Covered:
    * AI_PROVIDER resolution — only "groq" / "disabled" are honoured.
    * AI_PROVIDER=groq with GROQ_API_KEY -> AI enabled.
    * GROQ_API_KEY set with AI_PROVIDER unset -> Groq auto-enabled.
    * AI_PROVIDER=disabled turns the layer off regardless of keys.
    * AI_PROVIDER=groq with no key degrades to a safe disabled state (no crash).
    * A legacy AI_PROVIDER=openai value never selects a non-Groq backend.
    * The Groq HTTP call uses the correct base URL, model, Bearer header.
    * Groq API / network errors are handled safely (offline fallback).
    * No API key is ever placed in the AIAnalysis / audit trail / log output.
    * The AI layer never alters the deterministic risk score.

These tests never make a real network call — ``requests.post`` is
monkeypatched with a fake that records how it was called.
"""
from __future__ import annotations

import importlib
import json
from typing import Any, Dict

import pytest

import requests

from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import RiskLevel, RiskScore, ScoreBreakdown


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Env var names that influence AI provider resolution — cleared before each
# test so the host machine's real .env cannot leak in.
_AI_ENV_VARS = (
    "AI_PROVIDER",
    "OPENAI_API_KEY", "OPENAI_MODEL", "OPENAI_MAX_TOKENS", "OPENAI_TEMPERATURE",
    "GROQ_API_KEY", "GROQ_BASE_URL", "GROQ_MODEL",
    "GROQ_MAX_TOKENS", "GROQ_TEMPERATURE", "GROQ_TIMEOUT_SECONDS",
)


def _fresh_config(monkeypatch: pytest.MonkeyPatch, **env: str):
    """
    Reload ioc_enricher.utils.config with a controlled environment and return
    the freshly-read Config class. Config reads env at import time, so a reload
    is required for each scenario.

    The module applies an optional .env on import — IOC_ENRICHER_DOTENV=0
    keeps the host's real .env from re-populating the env vars we just cleared.
    """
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
    """Reload the analyzer module so it picks up the reloaded Config."""
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)
    return analyzer_mod


# A reply that satisfies the response schema (see test_ai_output_validation.py
# for the replies that must be rejected).
_VALID_REPLY = json.dumps({
    "summary": "ok", "analyst_note": "note", "key_findings": ["finding"],
    "prioritized_recommendations": [
        {"action": "review logs", "priority": "medium", "rationale": "context"}
    ],
    "ai_confidence": 0.5, "requires_human_review": False,
    "why_malicious": [], "why_benign": ["benign"],
})


class _FakeResponse:
    """Minimal stand-in for a ``requests.Response``."""

    def __init__(self, status_code: int = 200, json_body: Any = None) -> None:
        self.status_code = status_code
        self._json_body = (
            json_body
            if json_body is not None
            else {
                "choices": [{"message": {"content": _VALID_REPLY}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            }
        )

    def json(self) -> Any:
        if isinstance(self._json_body, ValueError):
            raise self._json_body
        return self._json_body


class _FakePost:
    """Records the args of the last ``requests.post`` call."""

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

    @property
    def last(self) -> Dict[str, Any]:
        assert self.calls, "requests.post was never called"
        return self.calls[-1]


@pytest.fixture
def fake_post(monkeypatch: pytest.MonkeyPatch):
    """Install a fake ``requests.post`` so no real network is used."""
    fake = _FakePost()
    monkeypatch.setattr(requests, "post", fake)
    return fake


def _risk_score() -> RiskScore:
    return RiskScore(
        score=42,
        level=RiskLevel.MEDIUM,
        breakdown=ScoreBreakdown(),
        reasons=["one source flagged the indicator"],
        active_data_points=["virustotal.malicious"],
        detection_confidence=0.5,
    )


@pytest.fixture(autouse=True)
def _restore_modules():
    """Reload config + analyzer back to their on-disk env after each test."""
    yield
    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)


# ---------------------------------------------------------------------------
# Config-level resolution
# ---------------------------------------------------------------------------

class TestProviderResolution:
    def test_unset_provider_with_groq_key_resolves_to_groq(self, monkeypatch):
        cfg = _fresh_config(monkeypatch, GROQ_API_KEY="gsk-test")
        assert cfg.resolve_ai_provider() == "groq"
        assert cfg.ai_enabled() is True

    def test_explicit_groq_provider(self, monkeypatch):
        cfg = _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        creds = cfg.ai_credentials()
        assert creds["provider"] == "groq"
        assert creds["base_url"] == "https://api.groq.com/openai/v1"
        assert creds["model"] == "openai/gpt-oss-20b"
        assert creds["timeout"] == 30

    def test_explicit_disabled_overrides_present_keys(self, monkeypatch):
        cfg = _fresh_config(
            monkeypatch, AI_PROVIDER="disabled", GROQ_API_KEY="gsk-x",
        )
        assert cfg.resolve_ai_provider() == "disabled"
        assert cfg.ai_enabled() is False

    def test_nothing_configured_resolves_to_disabled(self, monkeypatch):
        cfg = _fresh_config(monkeypatch)
        assert cfg.resolve_ai_provider() == "disabled"
        assert cfg.ai_enabled() is False

    def test_groq_provider_without_key_is_not_enabled(self, monkeypatch):
        cfg = _fresh_config(monkeypatch, AI_PROVIDER="groq")
        # provider is selected, but no key -> AI layer is not enabled
        assert cfg.resolve_ai_provider() == "groq"
        assert cfg.ai_enabled() is False

    def test_legacy_openai_provider_value_never_selects_openai(self, monkeypatch):
        # A leftover AI_PROVIDER=openai must NOT enable any non-Groq backend.
        # It is treated as unset: with no GROQ_API_KEY the layer is disabled.
        cfg = _fresh_config(monkeypatch, AI_PROVIDER="openai")
        assert cfg.resolve_ai_provider() == "disabled"
        assert cfg.ai_enabled() is False

    def test_legacy_openai_value_falls_back_to_groq_when_groq_key_set(self, monkeypatch):
        # AI_PROVIDER=openai is unrecognised -> behaves like unset -> Groq
        # auto-enables purely from GROQ_API_KEY. There is no OpenAI path.
        cfg = _fresh_config(
            monkeypatch, AI_PROVIDER="openai", GROQ_API_KEY="gsk-x",
        )
        assert cfg.resolve_ai_provider() == "groq"
        creds = cfg.ai_credentials()
        assert creds["provider"] == "groq"

    def test_openai_api_key_alone_does_not_enable_ai(self, monkeypatch):
        # An OPENAI_API_KEY in the environment must never enable the AI layer.
        cfg = _fresh_config(monkeypatch, OPENAI_API_KEY="sk-should-be-ignored")
        assert cfg.resolve_ai_provider() == "disabled"
        assert cfg.ai_enabled() is False

    def test_custom_groq_base_url_is_respected(self, monkeypatch):
        cfg = _fresh_config(
            monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x",
            GROQ_BASE_URL="https://example.test/v1",
        )
        assert cfg.ai_credentials()["base_url"] == "https://example.test/v1"

    def test_groq_token_and_timeout_overrides(self, monkeypatch):
        cfg = _fresh_config(
            monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x",
            GROQ_MAX_TOKENS="555", GROQ_TIMEOUT_SECONDS="12",
        )
        creds = cfg.ai_credentials()
        assert creds["max_tokens"] == 555
        assert creds["timeout"] == 12


# ---------------------------------------------------------------------------
# AIAnalyzer behaviour
# ---------------------------------------------------------------------------

class TestAnalyzerProviderSelection:
    def test_groq_call_uses_correct_url_model_and_headers(self, monkeypatch, fake_post):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-secret")
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        assert analyzer.enabled is True
        assert analyzer.provider == "groq"

        result = analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        assert result is not None
        assert result.ai_provider == "groq"

        call = fake_post.last
        assert call["url"] == "https://api.groq.com/openai/v1/chat/completions"
        assert call["json"]["model"] == "openai/gpt-oss-20b"
        assert call["headers"]["Authorization"] == "Bearer gsk-secret"
        assert call["headers"]["Content-Type"] == "application/json"
        # A timeout must always be applied.
        assert call["timeout"] is not None

    def test_custom_base_url_is_used_in_request(self, monkeypatch, fake_post):
        _fresh_config(
            monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x",
            GROQ_BASE_URL="https://example.test/openai/v1",
        )
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        assert fake_post.last["url"] == "https://example.test/openai/v1/chat/completions"

    def test_groq_payload_carries_temperature_and_max_tokens(self, monkeypatch, fake_post):
        _fresh_config(
            monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x",
            GROQ_MAX_TOKENS="800", GROQ_TEMPERATURE="0.1",
        )
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        body = fake_post.last["json"]
        assert body["max_tokens"] == 800
        assert body["temperature"] == 0.1
        # The schema-controlled system + user messages must both be sent.
        assert len(body["messages"]) == 2
        assert body["messages"][0]["role"] == "system"
        assert body["messages"][1]["role"] == "user"

    def test_groq_without_key_safe_disabled(self, monkeypatch, fake_post):
        _fresh_config(monkeypatch, AI_PROVIDER="groq")  # no GROQ_API_KEY
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        assert analyzer.enabled is False
        assert analyzer.provider == "disabled"

        # analyse() must still return a safe deterministic-only result and
        # must not have made any HTTP call.
        result = analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        assert result is not None
        assert result.ai_provider == "none"
        assert fake_post.calls == []

    def test_disabled_mode_returns_offline_fallback(self, monkeypatch, fake_post):
        _fresh_config(monkeypatch, AI_PROVIDER="disabled", GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        assert analyzer.enabled is False
        result = analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        assert result is not None
        assert result.ai_provider == "none"
        assert fake_post.calls == []

    def test_explicit_enabled_false_overrides_present_key(self, monkeypatch, fake_post):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer(enabled=False)
        assert analyzer.enabled is False


# ---------------------------------------------------------------------------
# Error handling — the AI layer must never crash the application
# ---------------------------------------------------------------------------

class TestGroqErrorHandling:
    def test_http_error_status_falls_back_safely(self, monkeypatch):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        fake = _FakePost(response=_FakeResponse(status_code=503))
        monkeypatch.setattr(requests, "post", fake)
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        result = analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        # No crash — a deterministic offline fallback is returned.
        assert result is not None
        assert result.ai_provider == "none"

    def test_network_error_falls_back_safely(self, monkeypatch):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        fake = _FakePost(
            response=requests.exceptions.ConnectionError("connection refused")
        )
        monkeypatch.setattr(requests, "post", fake)
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        result = analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        assert result is not None
        assert result.ai_provider == "none"

    def test_timeout_falls_back_safely(self, monkeypatch):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        fake = _FakePost(response=requests.exceptions.Timeout("timed out"))
        monkeypatch.setattr(requests, "post", fake)
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        result = analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        assert result is not None
        assert result.ai_provider == "none"

    def test_non_json_response_falls_back_safely(self, monkeypatch):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        fake = _FakePost(
            response=_FakeResponse(status_code=200, json_body=ValueError("bad json"))
        )
        monkeypatch.setattr(requests, "post", fake)
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        result = analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())
        assert result is not None
        assert result.ai_provider == "none"


# ---------------------------------------------------------------------------
# Secret leakage
# ---------------------------------------------------------------------------

class TestNoSecretLeak:
    def test_api_key_not_in_analysis_output(self, monkeypatch, fake_post):
        secret = "gsk-DO-NOT-LEAK-7f3a9c"
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY=secret)
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        result = analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, _risk_score())

        # The key must appear nowhere in the serialised result or audit trail.
        blob = repr(result.__dict__)
        if result.audit_trail is not None:
            blob += repr(result.audit_trail.__dict__)
        assert secret not in blob

    def test_api_key_not_in_error_message_on_failure(self, monkeypatch):
        secret = "gsk-DO-NOT-LEAK-error"
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY=secret)
        fake = _FakePost(response=_FakeResponse(status_code=401))
        monkeypatch.setattr(requests, "post", fake)
        analyzer_mod = _reload_analyzer()

        analyzer = analyzer_mod.AIAnalyzer()
        # _chat_completion raises a RuntimeError on a non-2xx status; its
        # message must never contain the key.
        with pytest.raises(RuntimeError) as exc_info:
            analyzer._chat_completion([{"role": "user", "content": "x"}])
        assert secret not in str(exc_info.value)

    def test_score_is_not_altered_by_ai(self, monkeypatch, fake_post):
        """The AI layer must never change the deterministic risk score."""
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()

        score = _risk_score()
        original = score.score
        analyzer = analyzer_mod.AIAnalyzer()
        analyzer.analyse("8.8.8.8", IOCType.IPV4, {}, score)
        assert score.score == original  # untouched


# ---------------------------------------------------------------------------
# Evidence-strength / EICAR awareness in the AI prompt
# ---------------------------------------------------------------------------

def _eicar_risk_score():
    return RiskScore(
        score=90,
        level=RiskLevel.CRITICAL,
        breakdown=ScoreBreakdown(),
        reasons=["EICAR test-file recognised."],
        active_data_points=["VT.malicious_count=65"],
        detection_confidence=0.95,
        evidence_strength="very_strong",
        is_known_test_file=True,
        test_file_family="EICAR",
        operational_risk_note="This is the EICAR anti-malware test file. It is safe by design.",
        vt_detection_ratio=0.87,
    )


def _strong_malicious_risk_score():
    return RiskScore(
        score=90,
        level=RiskLevel.CRITICAL,
        breakdown=ScoreBreakdown(virustotal=30, otx=15),
        reasons=["VirusTotal: 65/75 engines flagged as malicious."],
        active_data_points=["VT.malicious_count=65"],
        detection_confidence=0.85,
        evidence_strength="very_strong",
        vt_detection_ratio=0.87,
    )


class TestPromptEvidenceContext:
    """The prompt must include structured evidence facts the AI can rely on."""

    def test_eicar_context_added_to_user_prompt(self, monkeypatch, fake_post):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()
        analyzer = analyzer_mod.AIAnalyzer()

        analyzer.analyse(
            "44d88612fea8a8f36de82e1278abb02f",
            IOCType.MD5,
            {"VirusTotal": {"data": {"malicious_count": 65, "total_engines": 75}}},
            _eicar_risk_score(),
        )

        user_prompt = fake_post.last["json"]["messages"][1]["content"]
        assert "evidence_summary" in user_prompt
        assert '"is_known_eicar": true' in user_prompt
        assert '"test_file_family": "EICAR"' in user_prompt
        assert '"operational_context": "test_file"' in user_prompt

    def test_strong_evidence_marked_in_prompt(self, monkeypatch, fake_post):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()
        analyzer = analyzer_mod.AIAnalyzer()

        analyzer.analyse(
            "a" * 64,
            IOCType.SHA256,
            {"VirusTotal": {"data": {"malicious_count": 65, "total_engines": 75}}},
            _strong_malicious_risk_score(),
        )

        user_prompt = fake_post.last["json"]["messages"][1]["content"]
        assert '"evidence_strength": "very_strong"' in user_prompt
        assert '"operational_context": "malicious"' in user_prompt
        assert '"is_known_eicar": false' in user_prompt

    def test_system_prompt_warns_against_ambiguous_for_strong_evidence(
        self, monkeypatch, fake_post
    ):
        _fresh_config(monkeypatch, AI_PROVIDER="groq", GROQ_API_KEY="gsk-x")
        analyzer_mod = _reload_analyzer()
        analyzer = analyzer_mod.AIAnalyzer()

        analyzer.analyse(
            "a" * 64, IOCType.SHA256, {}, _strong_malicious_risk_score()
        )
        system_prompt = fake_post.last["json"]["messages"][0]["content"]
        lowered = system_prompt.lower()
        # Both the EICAR rule and the strong-evidence rule must be in the
        # system prompt; we don't want the AI saying "ambiguous" on either.
        assert "eicar" in lowered or "test file" in lowered
        assert "ambiguous" in lowered  # the prompt explicitly addresses it
        assert "do not set true just because the score is high" in lowered


class TestOfflineFallbackEicar:
    """Offline fallback must also re-frame EICAR sensibly."""

    def test_eicar_offline_fallback_not_panic(self, monkeypatch):
        _fresh_config(monkeypatch)  # AI fully disabled
        analyzer_mod = _reload_analyzer()
        analyzer = analyzer_mod.AIAnalyzer()
        assert analyzer.enabled is False

        result = analyzer.analyse(
            "44d88612fea8a8f36de82e1278abb02f",
            IOCType.MD5,
            {},
            _eicar_risk_score(),
        )
        assert result is not None
        assert result.requires_human_review is False
        joined = " ".join(result.recommendations + [result.summary]).lower()
        assert "test file" in joined or "validation" in joined
        # No panic vocabulary in the canned recommendations.
        for forbidden in ("isolate immediately", "outbreak", "active malware"):
            assert forbidden not in joined

    def test_strong_malicious_offline_not_flagged_for_review(self, monkeypatch):
        _fresh_config(monkeypatch)
        analyzer_mod = _reload_analyzer()
        analyzer = analyzer_mod.AIAnalyzer()

        result = analyzer.analyse(
            "a" * 64, IOCType.SHA256, {}, _strong_malicious_risk_score()
        )
        # very_strong evidence -> no "ambiguous" review flag.
        assert result.requires_human_review is False
