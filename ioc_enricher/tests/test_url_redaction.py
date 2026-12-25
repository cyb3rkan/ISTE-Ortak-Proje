"""
A URL indicator can carry secrets of the victim or of the analyst: a password
reset link (``?token=...``), a signed download link (``X-Amz-Signature``) or
credentials in the authority (``https://user:pass@host/``). Before the fix the
URL went verbatim to VirusTotal, AlienVault OTX and the Groq prompt.

Now every URL leaving the process is redacted first: userinfo is dropped and
the values of secret-shaped query/fragment parameters are masked. Everything
else is kept byte for byte, so a URL without secrets is looked up exactly as
before (same VirusTotal URL id, same OTX path).
"""
from __future__ import annotations

import base64
import importlib
import json
import urllib.parse
from typing import Any, Dict, List, Tuple

import pytest
import requests

from ioc_enricher.core.redact import REDACTED, redact_url
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import RiskLevel, RiskScore, ScoreBreakdown
from ioc_enricher.providers.otx import OTXProvider
from ioc_enricher.providers.virustotal import VirusTotalProvider

_SECRET = "s3cr3tVALUE"


# ---------------------------------------------------------------------------
# redact_url
# ---------------------------------------------------------------------------

class TestRedactUrl:
    @pytest.mark.parametrize("url", [
        "https://example.com/",
        "http://example.com/a/b.php?id=7&lang=tr",
        "https://example.com/p%20q?x=%2F..%2F&y=a+b",
        "https://example.com:8443/login?next=%2Fhome#section-2",
        "https://example.com/zip?zipcode=34000&author=bob",
    ])
    def test_url_without_secrets_is_unchanged(self, url: str) -> None:
        assert redact_url(url) == url

    def test_userinfo_is_removed(self) -> None:
        assert redact_url(f"https://alice:{_SECRET}@example.com/x") == "https://example.com/x"

    def test_userinfo_without_password_is_removed(self) -> None:
        assert redact_url("http://alice@example.com:8080/x") == "http://example.com:8080/x"

    def test_last_at_sign_ends_the_userinfo(self) -> None:
        assert redact_url(f"http://a@b:{_SECRET}@example.com/") == "http://example.com/"

    def test_at_sign_in_path_is_not_userinfo(self) -> None:
        url = "https://example.com/users/@alice?ref=1"
        assert redact_url(url) == url

    @pytest.mark.parametrize("name", [
        "token", "access_token", "AccessToken", "refresh-token", "id_token",
        "key", "api_key", "apikey", "X-Api-Key",
        "sig", "signature", "X-Amz-Signature",
        "code", "otp", "password", "passwd", "pwd", "pass",
        "secret", "client_secret", "session", "sessionid", "PHPSESSID", "sid",
        "auth", "authorization", "jwt", "credential",
    ])
    def test_secret_shaped_parameter_value_is_masked(self, name: str) -> None:
        out = redact_url(f"https://example.com/r?lang=tr&{name}={_SECRET}&page=2")
        assert _SECRET not in out
        assert out == f"https://example.com/r?lang=tr&{name}={REDACTED}&page=2"

    def test_secret_in_fragment_is_masked(self) -> None:
        out = redact_url(f"https://example.com/cb#access_token={_SECRET}&state=xyz")
        assert out == f"https://example.com/cb#access_token={REDACTED}&state=xyz"

    def test_repeated_and_empty_parameters(self) -> None:
        out = redact_url(f"https://example.com/?token=&token={_SECRET}&flag")
        assert out == f"https://example.com/?token=&token={REDACTED}&flag"

    def test_percent_encoded_parameter_name_is_recognised(self) -> None:
        out = redact_url(f"https://example.com/?%74oken={_SECRET}")
        assert _SECRET not in out

    def test_value_containing_equals_sign_is_masked_whole(self) -> None:
        out = redact_url(f"https://example.com/?sig={_SECRET}==&a=1")
        assert out == f"https://example.com/?sig={REDACTED}&a=1"

    def test_userinfo_and_query_together(self) -> None:
        out = redact_url(f"https://bob:{_SECRET}@example.com/reset?token={_SECRET}")
        assert out == f"https://example.com/reset?token={REDACTED}"

    def test_non_string_input_is_rejected(self) -> None:
        with pytest.raises(TypeError):
            redact_url(None)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Providers: what is actually requested
# ---------------------------------------------------------------------------

_HOSTILE_URL = f"https://carol:{_SECRET}@phish.example/reset?token={_SECRET}&lang=en"
_REDACTED_URL = f"https://phish.example/reset?token={REDACTED}&lang=en"


def _requests_made(provider, url: str) -> List[Tuple[str, Dict[str, Any]]]:
    seen: List[Tuple[str, Dict[str, Any]]] = []

    def fake_request(method, request_url, **kwargs):
        seen.append((request_url, kwargs))
        return provider._unsupported("test")

    provider._request = fake_request  # type: ignore[method-assign]
    provider.lookup_url(url)
    return seen


def _leaks(text: str) -> bool:
    """Does *text* carry the secret raw, percent-encoded or base64url-encoded?"""
    if _SECRET in text or _SECRET in urllib.parse.unquote(text):
        return True
    for segment in text.split("/"):
        padded = segment + "=" * (-len(segment) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded).decode("utf-8", "replace")
        except (ValueError, TypeError):
            continue
        if _SECRET in decoded:
            return True
    return False


def test_virustotal_looks_up_the_redacted_url() -> None:
    provider = VirusTotalProvider(api_key="k", timeout=5)
    (request_url, _), = _requests_made(provider, _HOSTILE_URL)
    expected_id = base64.urlsafe_b64encode(_REDACTED_URL.encode()).decode().rstrip("=")
    assert request_url.endswith(f"/urls/{expected_id}")


def test_virustotal_url_id_is_unchanged_for_a_url_without_secrets() -> None:
    url = "https://example.com/a?id=7"
    provider = VirusTotalProvider(api_key="k", timeout=5)
    (request_url, _), = _requests_made(provider, url)
    assert request_url.endswith(
        "/urls/" + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    )


def test_otx_looks_up_the_redacted_url() -> None:
    provider = OTXProvider(api_key="k", timeout=5)
    (request_url, _), = _requests_made(provider, _HOSTILE_URL)
    assert urllib.parse.quote(_REDACTED_URL, safe="") in request_url


def _url_capable_providers():
    import ioc_enricher.providers as package
    from ioc_enricher.providers.base import BaseProvider

    for info in __import__("pkgutil").iter_modules(package.__path__):
        importlib.import_module(f"{package.__name__}.{info.name}")
    found = []
    stack = list(BaseProvider.__subclasses__())
    while stack:
        cls = stack.pop()
        stack.extend(cls.__subclasses__())
        if IOCType.URL in getattr(cls, "SUPPORTED_IOC_TYPES", ()):
            found.append(cls)
    return sorted(found, key=lambda c: c.__name__)


def test_url_capable_providers_are_discovered() -> None:
    names = {cls.__name__ for cls in _url_capable_providers()}
    assert {"VirusTotalProvider", "OTXProvider"} <= names


@pytest.mark.parametrize("cls", _url_capable_providers(), ids=lambda c: c.__name__)
def test_no_url_capable_provider_sends_the_secret(cls) -> None:
    provider = cls(api_key="k", timeout=5)
    for request_url, kwargs in _requests_made(provider, _HOSTILE_URL):
        assert not _leaks(request_url)
        assert not _leaks(json.dumps(kwargs, default=str))


# ---------------------------------------------------------------------------
# Groq prompt
# ---------------------------------------------------------------------------

_AI_ENV_VARS = (
    "AI_PROVIDER", "OPENAI_API_KEY", "GROQ_API_KEY", "GROQ_BASE_URL", "GROQ_MODEL",
    "GROQ_MAX_TOKENS", "GROQ_TEMPERATURE", "GROQ_TIMEOUT_SECONDS",
    "REDACT_BEFORE_AI", "REDACT_FIELDS",
)


class _Response:
    status_code = 200

    def json(self) -> Any:
        reply = json.dumps({
            "summary": "Özet", "analyst_note": "Not", "key_findings": ["Bulgu"],
            "prioritized_recommendations": [
                {"action": "Logları inceleyin.", "priority": "medium", "rationale": "Gerekçe"}
            ],
            "ai_confidence": 0.5, "requires_human_review": True,
            "why_malicious": [], "why_benign": ["Güçlü benign kanıt görülmedi."],
        })
        return {"choices": [{"message": {"content": reply}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1}}


@pytest.fixture
def groq(monkeypatch):
    for var in _AI_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")
    monkeypatch.setenv("AI_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk-test-dummy")
    import ioc_enricher.utils.config as config_mod
    importlib.reload(config_mod)
    import ioc_enricher.core.analyzer as analyzer_mod
    importlib.reload(analyzer_mod)
    calls: List[Dict[str, Any]] = []

    def transport(url: str, **kwargs: Any) -> Any:
        calls.append(kwargs)
        return _Response()

    monkeypatch.setattr(requests, "post", transport)
    analyzer = analyzer_mod.AIAnalyzer()
    assert analyzer.enabled
    yield analyzer, calls
    importlib.reload(config_mod)
    importlib.reload(analyzer_mod)


def _user_prompt(groq, ioc: str, ioc_type: IOCType) -> str:
    analyzer, calls = groq
    risk = RiskScore(
        score=55, level=RiskLevel.MEDIUM, breakdown=ScoreBreakdown(),
        reasons=["VirusTotal: 3/90 engines flagged as malicious."],
        active_data_points=["VT.malicious_count=3"],
        detection_confidence=0.5, evidence_strength="moderate",
    )
    provider_results = {"VirusTotal": {"status": "success", "data": {
        "malicious_count": 3, "suspicious_count": 0, "total_engines": 90,
    }}}
    analyzer.analyse(ioc, ioc_type, provider_results, risk)
    assert calls, "the model was not called"
    return calls[-1]["json"]["messages"][1]["content"]


def _prompt_ioc(user_prompt: str) -> str:
    return json.loads(user_prompt.split("IOC Enrichment Data:\n", 1)[1])["ioc"]


def test_groq_prompt_carries_the_redacted_url(groq) -> None:
    user = _user_prompt(groq, _HOSTILE_URL, IOCType.URL)
    assert _SECRET not in user
    assert _prompt_ioc(user) == _REDACTED_URL


def test_groq_prompt_keeps_a_url_without_secrets(groq) -> None:
    url = "https://example.com/a?id=7"
    assert _prompt_ioc(_user_prompt(groq, url, IOCType.URL)) == url


def test_groq_prompt_keeps_non_url_indicators(groq) -> None:
    assert _prompt_ioc(_user_prompt(groq, "203.0.113.7", IOCType.IPV4)) == "203.0.113.7"
