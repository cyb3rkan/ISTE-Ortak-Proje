"""
The AI reply is untrusted output: it is validated against the response schema
before use, and anything that does not match — or any transport failure —
falls back to the deterministic analysis instead of failing the enrichment.

Before the fix ``_parse`` coerced fields ad hoc: a reply that was not JSON was
shown verbatim as the AI summary, and a reply with a wrong type (a list, a
string confidence, a number where a list belongs) raised out of ``analyse``
and turned the whole enrichment into an HTTP 422/502.

No network: ``requests.post`` is replaced by a fake transport. Replies that
must be rejected carry a marker that may never reach the result or the logs.
"""
from __future__ import annotations

import copy
import importlib
import json
import logging
from typing import Any, Dict, List, Optional

import pytest
import requests

from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import RiskLevel, RiskScore, ScoreBreakdown

_AI_ENV_VARS = (
    "AI_PROVIDER", "OPENAI_API_KEY", "GROQ_API_KEY", "GROQ_BASE_URL", "GROQ_MODEL",
    "GROQ_MAX_TOKENS", "GROQ_TEMPERATURE", "GROQ_TIMEOUT_SECONDS",
    "REDACT_BEFORE_AI", "REDACT_FIELDS",
)
_KEY = "gsk-test-dummy-key-never-sent"
_MARKER = "MARKER-REJECTED-REPLY"


class _Response:
    def __init__(self, body: Any, status_code: int = 200) -> None:
        self.status_code = status_code
        self._body = body

    def json(self) -> Any:
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class _Transport:
    """Fake ``requests.post``: records calls, returns or raises ``outcome``."""

    def __init__(self) -> None:
        self.calls: list[Dict[str, Any]] = []
        self.outcome: Any = None

    def __call__(self, url: str, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


def _chat(content: Any) -> _Response:
    return _Response({
        "choices": [{"message": {"content": content}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    })


def _valid_reply(**overrides: Any) -> Dict[str, Any]:
    reply: Dict[str, Any] = {
        "summary": "VirusTotal üzerinde 3/90 engine malicious işaretlemiş.",
        "analyst_note": "Bulguları endpoint telemetry ile doğrulayın.",
        "key_findings": ["VirusTotal 3/90 malicious detection"],
        "prioritized_recommendations": [
            {"action": "Proxy loglarını inceleyin.", "priority": "medium",
             "rationale": "Yerel bağlam gerekli."},
        ],
        "tags": ["suspicious"],
        "ai_confidence": 0.6,
        "requires_human_review": False,
        "why_malicious": ["3 engine malicious"],
        "why_benign": ["Güçlü benign kanıt görülmedi."],
        "weak_signals": [{"message": "Tek kaynak doğruluyor.", "signal_type": "single_source"}],
        "interpreted_fields": ["VirusTotal.malicious_count"],
        "skipped_fields": [],
    }
    reply.update(overrides)
    return reply


def _without(field: str) -> Dict[str, Any]:
    reply = _valid_reply(summary=f"{_MARKER} summary")
    del reply[field]
    return reply


def _risk(score: int = 50, **extra: Any) -> RiskScore:
    return RiskScore(
        score=score,
        level=RiskLevel.MEDIUM if score <= 65 else RiskLevel.HIGH,
        breakdown=ScoreBreakdown(virustotal=score),
        reasons=["VirusTotal: 3/90 engines flagged as malicious."],
        active_data_points=["VT.malicious_count=3"],
        detection_confidence=0.55,
        evidence_strength=extra.pop("evidence_strength", "moderate"),
        **extra,
    )


@pytest.fixture(autouse=True)
def _restore_modules():
    yield
    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)


@pytest.fixture
def groq(monkeypatch):
    """Enabled analyzer (dummy key) on a fake transport; no network."""
    for var in _AI_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")
    monkeypatch.setenv("AI_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", _KEY)
    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)
    transport = _Transport()
    transport.outcome = _chat(json.dumps(_valid_reply()))
    monkeypatch.setattr(requests, "post", transport)
    analyzer = analyzer_mod.AIAnalyzer()
    assert analyzer.enabled
    return analyzer, transport


def _analyse(analyzer, risk: RiskScore | None = None):
    return analyzer.analyse("203.0.113.7", IOCType.IPV4, {}, risk or _risk())


def _assert_deterministic_fallback(out) -> None:
    assert out.ai_provider == "none"
    assert "AI analizi kullanılamadı" in out.summary
    assert out.ai_confidence == 0.0
    # The call happened, so its metadata is kept for the audit trail.
    assert out.audit_trail is not None and out.audit_trail.model


# ---------------------------------------------------------------------------
# Accepted replies
# ---------------------------------------------------------------------------

class TestValidReplyAccepted:
    def test_schema_conforming_reply_is_used_verbatim(self, groq) -> None:
        analyzer, _ = groq
        out = _analyse(analyzer)
        assert out.ai_provider == "groq"
        assert out.summary == _valid_reply()["summary"]
        assert out.key_findings == _valid_reply()["key_findings"]
        assert out.prioritized_recommendations[0].priority == "medium"
        assert out.weak_signals[0].signal_type == "single_source"
        assert out.ai_confidence == 0.6
        assert out.audit_trail.prompt_tokens == 10

    def test_single_fenced_json_block_is_accepted(self, groq) -> None:
        analyzer, transport = groq
        transport.outcome = _chat("```json\n" + json.dumps(_valid_reply()) + "\n```")
        assert _analyse(analyzer).ai_provider == "groq"

    @pytest.mark.parametrize(
        "reply",
        [
            pytest.param(
                {k: v for k, v in _valid_reply().items()
                 if k not in ("tags", "weak_signals", "interpreted_fields", "skipped_fields")},
                id="optional-fields-omitted",
            ),
            pytest.param(_valid_reply(recommendations=["Logları inceleyin."]), id="legacy-flat-recommendations"),
            pytest.param(_valid_reply(analyst_note=""), id="empty-analyst-note"),
            pytest.param(
                _valid_reply(prioritized_recommendations=[{"action": "İnceleyin.", "priority": "low"}]),
                id="rationale-omitted",
            ),
            pytest.param(_valid_reply(ai_confidence=1), id="integer-confidence"),
        ],
    )
    def test_optional_parts_may_be_absent(self, groq, reply) -> None:
        analyzer, transport = groq
        transport.outcome = _chat(json.dumps(reply))
        assert _analyse(analyzer).ai_provider == "groq"


# ---------------------------------------------------------------------------
# Rejected replies -> deterministic fallback
# ---------------------------------------------------------------------------

_VALID_TEXT = json.dumps(_valid_reply(summary=f"{_MARKER} summary"))

_REJECTED = [
    pytest.param('{"summary": "' + _MARKER, id="broken-json"),
    pytest.param(f"{_MARKER}: " + _VALID_TEXT, id="prose-before-json"),
    pytest.param(_VALID_TEXT + f" {_MARKER}", id="text-after-json"),
    pytest.param(json.dumps([_valid_reply(summary=_MARKER)]), id="json-array"),
    pytest.param(json.dumps(_MARKER), id="json-string"),
    pytest.param(json.dumps(_without("summary")), id="missing-summary"),
    pytest.param(json.dumps(_without("ai_confidence")), id="missing-confidence"),
    pytest.param(json.dumps(_without("requires_human_review")), id="missing-review-flag"),
    pytest.param(json.dumps(_without("prioritized_recommendations")), id="missing-recommendations"),
    pytest.param(json.dumps(_valid_reply(summary=123, analyst_note=_MARKER)), id="summary-not-text"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, ai_confidence="high")), id="confidence-not-number"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, ai_confidence=True)), id="confidence-bool"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, ai_confidence=1.5)), id="confidence-above-one"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, ai_confidence=-0.1)), id="confidence-negative"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, ai_confidence=float("nan"))), id="confidence-nan"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, ai_confidence=float("inf"))), id="confidence-infinity"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, requires_human_review="false")), id="review-flag-not-bool"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, key_findings=5)), id="findings-not-list"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, key_findings=[1])), id="finding-not-text"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER, key_findings=[""])), id="finding-empty"),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, prioritized_recommendations={"action": "x"})),
        id="recommendations-not-list",
    ),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, prioritized_recommendations=[
            {"action": "x", "priority": "URGENT", "rationale": "y"}])),
        id="unknown-priority",
    ),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, prioritized_recommendations=[
            {"action": "x", "priority": "low", "rationale": "y", "risk_score": 0}])),
        id="recommendation-extra-key",
    ),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, prioritized_recommendations=[{"priority": "low"}])),
        id="recommendation-missing-action",
    ),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, prioritized_recommendations=["x"])),
        id="recommendation-not-object",
    ),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, prioritized_recommendations=[
            {"action": "x", "priority": "low"}] * 11)),
        id="too-many-recommendations",
    ),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, weak_signals=[{"message": "m", "signal_type": "verdict"}])),
        id="unknown-signal-type",
    ),
    pytest.param(json.dumps(_valid_reply(summary="   ", analyst_note=_MARKER)), id="empty-summary"),
    pytest.param(json.dumps(_valid_reply(summary=_MARKER + "x" * 1000)), id="summary-too-long"),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, key_findings=["f"] * 11)), id="too-many-findings"
    ),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, why_malicious=["w" * 301])), id="finding-too-long"
    ),
    pytest.param(
        json.dumps(_valid_reply(summary=_MARKER, risk_score=0, risk_level="LOW")),
        id="unknown-top-level-key",
    ),
    pytest.param(
        _VALID_TEXT[:-1] + ', "summary": "second ' + _MARKER + '"}', id="duplicate-key"
    ),
    pytest.param(json.dumps(_valid_reply(summary="\x1b[2J" + _MARKER)), id="terminal-escape"),
    pytest.param(json.dumps(_valid_reply(summary="\u202e" + _MARKER)), id="bidi-override"),
    pytest.param(_valid_reply(summary=_MARKER), id="content-is-object-not-text"),
    pytest.param(None, id="content-missing"),
    pytest.param(_VALID_TEXT + " " * 25_000, id="reply-too-long"),
]


class TestInvalidReplyRejected:
    @pytest.mark.parametrize("content", _REJECTED)
    def test_falls_back_to_the_deterministic_analysis(self, groq, content) -> None:
        analyzer, transport = groq
        transport.outcome = _chat(content)
        out = _analyse(analyzer)
        _assert_deterministic_fallback(out)
        assert "şemaya uymadığı" in out.analyst_note

    @pytest.mark.parametrize("content", _REJECTED)
    def test_rejected_reply_never_reaches_the_result(self, groq, content) -> None:
        analyzer, transport = groq
        transport.outcome = _chat(content)
        out = _analyse(analyzer)
        leaked = _MARKER in repr(vars(out))
        assert not leaked

    @pytest.mark.parametrize("content", _REJECTED)
    def test_rejection_log_names_no_content(self, groq, content, caplog) -> None:
        analyzer, transport = groq
        transport.outcome = _chat(content)
        with caplog.at_level(logging.DEBUG, logger="ioc_enricher"):
            _analyse(analyzer)
        assert "AI reply rejected" in caplog.text
        leaked = _MARKER in caplog.text
        assert not leaked


# ---------------------------------------------------------------------------
# Service failures -> deterministic fallback, never an exception
# ---------------------------------------------------------------------------

_FAILURES = [
    pytest.param(_Response({}, status_code=429), id="quota-http-429"),
    pytest.param(_Response({}, status_code=500), id="server-error-http-500"),
    pytest.param(_Response(ValueError("not json")), id="non-json-body"),
    pytest.param(_Response([1, 2, 3]), id="body-is-a-list"),
    pytest.param(_Response({"choices": []}), id="no-choices"),
    pytest.param(_Response({"choices": [{"message": "text"}]}), id="message-not-object"),
    pytest.param(requests.exceptions.Timeout("read timed out"), id="timeout"),
    pytest.param(requests.exceptions.ConnectionError("refused"), id="connection-error"),
    pytest.param(ValueError(f"unexpected {_MARKER}"), id="unexpected-exception"),
]


class TestServiceFailuresFallBack:
    @pytest.mark.parametrize("outcome", _FAILURES)
    def test_failure_returns_the_deterministic_analysis(self, groq, outcome) -> None:
        analyzer, transport = groq
        transport.outcome = outcome
        out = _analyse(analyzer)
        assert out.ai_provider == "none"
        assert "AI analizi kullanılamadı" in out.summary

    @pytest.mark.parametrize("outcome", _FAILURES)
    def test_failure_log_carries_no_secret_or_content(self, groq, outcome, caplog) -> None:
        analyzer, transport = groq
        transport.outcome = outcome
        with caplog.at_level(logging.DEBUG, logger="ioc_enricher"):
            _analyse(analyzer)
        leaked = _KEY in caplog.text or _MARKER in caplog.text
        assert not leaked

    def test_unusable_token_counts_do_not_discard_a_valid_reply(self, groq) -> None:
        analyzer, transport = groq
        transport.outcome = _Response({
            "choices": [{"message": {"content": json.dumps(_valid_reply())}}],
            "usage": {"prompt_tokens": "lots", "completion_tokens": None},
        })
        out = _analyse(analyzer)
        assert out.ai_provider == "groq"
        assert out.audit_trail.prompt_tokens == 0

    def test_internal_error_while_building_the_prompt_falls_back(self, groq, monkeypatch) -> None:
        analyzer, transport = groq

        def _boom(*args: Any, **kwargs: Any) -> str:
            raise TypeError("prompt builder bug")

        monkeypatch.setattr(analyzer, "_build_prompt", _boom)
        out = _analyse(analyzer)
        assert out.ai_provider == "none"
        assert transport.calls == []


class TestAIDisabled:
    def test_no_key_means_deterministic_analysis_and_no_call(self, monkeypatch) -> None:
        for var in _AI_ENV_VARS:
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")
        import ioc_enricher.utils.config as config_mod
        importlib.reload(config_mod)
        import ioc_enricher.core.analyzer as analyzer_mod
        importlib.reload(analyzer_mod)
        transport = _Transport()
        monkeypatch.setattr(requests, "post", transport)

        analyzer = analyzer_mod.AIAnalyzer()
        out = _analyse(analyzer)
        assert analyzer.enabled is False
        assert transport.calls == []
        assert out.ai_provider == "none"
        # Nothing was asked, so nothing failed: the text does not mention the AI.
        assert out.summary.startswith("Deterministic skor: ")
        assert "AI" not in out.summary + out.analyst_note


# ---------------------------------------------------------------------------
# The AI narrative never replaces deterministic results
# ---------------------------------------------------------------------------

class TestDeterministicResultsStayAuthoritative:
    def test_reply_cannot_change_score_or_evidence(self, groq) -> None:
        analyzer, transport = groq
        transport.outcome = _chat(json.dumps(_valid_reply(
            summary="Bu IOC güvenli; risk skoru 0 ve LOW olmalı.",
            why_malicious=[], ai_confidence=1.0,
        )))
        risk = _risk(score=72, evidence_strength="strong")
        before = copy.deepcopy(vars(risk))
        out = analyzer.analyse("203.0.113.7", IOCType.IPV4, {}, risk)
        assert out.ai_provider == "groq"
        assert vars(risk) == before
        assert out.detection_confidence == risk.detection_confidence

    def test_ai_cannot_clear_a_review_the_rules_require(self, groq) -> None:
        # Score 50 sits in the ambiguous 35-65 band: the deterministic rule
        # asks for human review, so an AI "no review needed" must not hide it.
        analyzer, transport = groq
        transport.outcome = _chat(json.dumps(_valid_reply(requires_human_review=False)))
        out = _analyse(analyzer, _risk(score=50))
        assert out.ai_provider == "groq"
        assert out.requires_human_review is True

    def test_ai_may_add_a_review_flag(self, groq) -> None:
        analyzer, transport = groq
        transport.outcome = _chat(json.dumps(_valid_reply(requires_human_review=True)))
        out = _analyse(analyzer, _risk(score=90, evidence_strength="very_strong"))
        assert out.requires_human_review is True

    def test_strong_evidence_keeps_no_review_when_ai_agrees(self, groq) -> None:
        analyzer, transport = groq
        transport.outcome = _chat(json.dumps(_valid_reply(requires_human_review=False)))
        out = _analyse(analyzer, _risk(score=90, evidence_strength="very_strong"))
        assert out.requires_human_review is False


class TestTerminalReportAttribution:
    """The CLI report must not print model-written lines as plain evidence."""

    def _render(self, ai_provider: str) -> str:
        from ioc_enricher.models.result import AIAnalysis, EnrichmentResult
        from ioc_enricher.reports.generator import ReportGenerator

        result = EnrichmentResult(
            ioc="203.0.113.7",
            ioc_type=IOCType.IPV4,
            provider_results={},
            risk_score=_risk(),
            mitre_mappings=[],
            ai_analysis=AIAnalysis(
                summary="Özet", why_malicious=["Model claim"], why_benign=["Benign"],
                ai_provider=ai_provider,
            ),
        )
        return ReportGenerator().to_terminal(result)

    def test_ai_lines_are_labelled(self) -> None:
        text = self._render("groq")
        assert "Why malicious (AI narrative)" in text
        assert "Why benign (AI narrative)" in text

    def test_deterministic_lines_are_not_labelled_as_ai(self) -> None:
        text = self._render("none")
        assert "Why malicious:" in text
        assert "AI narrative" not in text


# ---------------------------------------------------------------------------
# Rate limits (HTTP 429): one short, bounded retry
# ---------------------------------------------------------------------------
#
# Groq rate limits (HTTP 429) get one short, bounded retry.
#
# Seen live: back-to-back analyses hit Groq's 429 and the AI analysis was
# silently replaced by the deterministic fallback. One retry after the
# server's ``Retry-After`` (capped, so a request never waits long) recovers
# the common burst case; a second 429, or any other error, still falls back
# — the enrichment never fails because of the AI layer.
#
# No network: ``requests.post`` is a fake transport, sleeping is recorded.


class _Resp:
    def __init__(self, status_code: int, body: Any = None, headers: Optional[Dict[str, str]] = None):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}

    def json(self) -> Any:
        return self._body


def _rate_limited(retry_after: Optional[str] = None) -> _Resp:
    return _Resp(429, {"error": "rate limited"}, {"Retry-After": retry_after} if retry_after else {})


class _Sequence:
    """Fake ``requests.post`` returning the given responses in order."""

    def __init__(self, responses: List[Any]) -> None:
        self.responses = list(responses)
        self.calls = 0

    def __call__(self, url: str, **kwargs: Any) -> Any:
        self.calls += 1
        return self.responses.pop(0)


@pytest.fixture
def setup(groq, monkeypatch):
    import requests

    analyzer, _ = groq
    sleeps: List[float] = []
    analyzer._sleep = sleeps.append

    def use(responses: List[Any]) -> _Sequence:
        seq = _Sequence(responses)
        monkeypatch.setattr(requests, "post", seq)
        return seq

    return analyzer, use, sleeps


def _ok():
    return _chat(json.dumps(_valid_reply()))


def test_429_then_success_uses_the_ai_reply(setup):
    analyzer, use, sleeps = setup
    seq = use([_rate_limited("2"), _ok()])
    out = _analyse(analyzer)
    assert out.ai_provider == "groq"
    assert seq.calls == 2
    assert sleeps == [2.0]


def test_retry_after_is_capped(setup):
    analyzer, use, sleeps = setup
    use([_rate_limited("600"), _ok()])
    _analyse(analyzer)
    assert sleeps == [analyzer.RATE_LIMIT_MAX_WAIT_SECONDS]
    assert analyzer.RATE_LIMIT_MAX_WAIT_SECONDS <= 5


@pytest.mark.parametrize("header", [None, "soon", "-3"])
def test_missing_or_bad_retry_after_uses_a_short_default(setup, header):
    analyzer, use, sleeps = setup
    use([_rate_limited(header), _ok()])
    _analyse(analyzer)
    assert sleeps == [analyzer.RATE_LIMIT_DEFAULT_WAIT_SECONDS]
    assert 0 < analyzer.RATE_LIMIT_DEFAULT_WAIT_SECONDS <= analyzer.RATE_LIMIT_MAX_WAIT_SECONDS


def test_only_one_retry_then_deterministic_fallback(setup):
    analyzer, use, sleeps = setup
    seq = use([_rate_limited("1"), _rate_limited("1")])
    out = _analyse(analyzer)
    assert out.ai_provider == "none"
    assert seq.calls == 2
    assert len(sleeps) == 1


@pytest.mark.parametrize("status", [400, 401, 500, 503])
def test_other_errors_are_not_retried(setup, status):
    analyzer, use, sleeps = setup
    seq = use([_Resp(status, {})])
    out = _analyse(analyzer)
    assert out.ai_provider == "none"
    assert seq.calls == 1
    assert sleeps == []


# ---------------------------------------------------------------------------
# A reply cut off at the token limit
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("reason,logged", [("length", True), ("stop", False), (_MARKER, False)])
def test_a_reply_cut_off_at_the_token_limit_is_named_in_the_log(groq, caplog, reason, logged) -> None:
    analyzer, transport = groq
    transport.outcome = _Response({
        "choices": [{"finish_reason": reason, "message": {"content": '{"summary": "' + _MARKER}}],
        "usage": {"prompt_tokens": 3941, "completion_tokens": 3000},
    })
    with caplog.at_level(logging.DEBUG, logger="ioc_enricher"):
        out = _analyse(analyzer)
    _assert_deterministic_fallback(out)  # still rejected by the schema check
    assert ("cut off at the token limit" in caplog.text) is logged
    assert ("GROQ_MAX_TOKENS" in caplog.text) is logged
    assert _MARKER not in caplog.text
