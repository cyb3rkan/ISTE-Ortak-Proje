"""
Phase 4 scoring regressions: the deterministic score rests on provider
evidence, never on URL shape alone, and its explanation keeps "clean",
"no answer" and "conflicting" apart.

Verified before the fix (pre-Phase-4 scorer, same inputs):

* ``http://203.0.113.10:8000/index.html`` scored 65/HIGH with no provider
  answer at all — and still 65/HIGH with VirusTotal reporting 0/90. The
  ``/i`` path token matched ``/index.html`` and the URLhaus-shape floor (65)
  needed no provider corroboration; the pattern-only additive cap (28) also
  exceeded the documented "never above LOW on its own".
* A Google Forms URL with VirusTotal 9/94 + phishing categories scored 8/LOW
  and a GitHub-hosted payload with 25/90 detections 9/LOW: the benign-host
  allowlist wiped provider-grounded lifts and floors, while the reasons still
  claimed the category lift.
* VirusTotal answering without any engine result counted as a responding
  (clean) provider, and a clean 0/N verdict never appeared in the reasons.

Provider results are fixed test data; nothing here touches the network.
"""
from __future__ import annotations

import pytest

from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import (
    AIAnalysis,
    ProviderResult,
    ProviderStatus,
    RiskLevel,
)


def _ok(name: str, data: dict | None) -> ProviderResult:
    return ProviderResult(provider=name, status=ProviderStatus.SUCCESS, data=data)


def _status(name: str, status: ProviderStatus) -> ProviderResult:
    return ProviderResult(provider=name, status=status, error="provider error")


def _score(results: dict, value: str, ioc_type: IOCType):
    return RiskScorer().score(results, ioc_value=value, ioc_type=ioc_type)


def _reconciles(risk) -> bool:
    return risk.breakdown.total() + sum(a.points for a in risk.score_adjustments) == risk.score


_VT_CLEAN = {"malicious_count": 0, "suspicious_count": 0, "total_engines": 90, "categories": {}}
_IP_URL = "http://203.0.113.10:8000"
_FORMS = "https://docs.google.com/forms/d/e/1FAIpQLSf-example/viewform"
_GITHUB_PAYLOAD = "https://github.com/someuser/tool/releases/download/v1/payload.exe"


def _forms_phishing() -> dict:
    return {
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 9, "suspicious_count": 1, "total_engines": 94,
            "categories": {"Fortinet": "phishing", "Sophos": "phishing and fraud"},
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 2}),
    }


def _github_payload() -> dict:
    return {"VirusTotal": _ok("VirusTotal", {
        "malicious_count": 25, "total_engines": 90, "categories": {"Vendor": "malware"},
    })}


# ---------------------------------------------------------------------------
# 1. URL shape alone never produces a high score
# ---------------------------------------------------------------------------

_PATTERN_ONLY = [
    pytest.param(f"{_IP_URL}/index.html", id="report-example-index-html"),
    pytest.param(f"{_IP_URL}/", id="ip-port-root"),
    pytest.param(f"{_IP_URL}/images/logo.png", id="images-path"),
    pytest.param(f"{_IP_URL}/i", id="mirai-style-i"),
    pytest.param("http://evil.example:8888/download.php", id="domain-download-path"),
]


class TestUrlShapeAloneStaysLow:
    @pytest.mark.parametrize("value", _PATTERN_ONLY)
    def test_no_provider_answer_keeps_it_low(self, value: str) -> None:
        risk = _score({}, value, IOCType.URL)
        assert risk.level == RiskLevel.LOW
        assert risk.score <= 20
        assert risk.evidence_status == "insufficient_data"

    @pytest.mark.parametrize("value", _PATTERN_ONLY)
    def test_clean_virustotal_answer_keeps_it_low(self, value: str) -> None:
        risk = _score({"VirusTotal": _ok("VirusTotal", _VT_CLEAN)}, value, IOCType.URL)
        assert risk.level == RiskLevel.LOW
        assert "urlhaus_payload_pattern_floor" not in risk.applied_floors

    def test_executable_on_ip_and_odd_port_is_capped_at_medium(self) -> None:
        # The documented pure-pattern triad: MEDIUM 45, never HIGH.
        risk = _score({}, f"{_IP_URL}/loader.exe", IOCType.URL)
        assert risk.score == 45
        assert risk.level == RiskLevel.MEDIUM

    def test_index_html_is_not_a_payload_path(self) -> None:
        risk = _score({}, f"{_IP_URL}/index.html", IOCType.URL)
        assert "suspicious_path" not in risk.url_pattern_signals

    def test_bare_i_segment_is_still_recognised(self) -> None:
        risk = _score({}, f"{_IP_URL}/i", IOCType.URL)
        assert "suspicious_path" in risk.url_pattern_signals


class TestUrlhausFloorNeedsCorroboration:
    def test_payload_shape_with_virustotal_corroboration_is_high(self) -> None:
        results = {"VirusTotal": _ok("VirusTotal", {"malicious_count": 8, "total_engines": 90})}
        risk = _score(results, f"{_IP_URL}/bin.sh", IOCType.URL)
        assert risk.score == 65
        assert risk.level == RiskLevel.HIGH
        assert "urlhaus_payload_pattern_floor" in risk.applied_floors

    def test_payload_shape_with_category_corroboration_is_high(self) -> None:
        results = {"VirusTotal": _ok("VirusTotal", {
            "malicious_count": 0, "total_engines": 90,
            "categories": {"Dr.Web": "known infection source"},
        })}
        risk = _score(results, f"{_IP_URL}/bin.sh", IOCType.URL)
        assert risk.level == RiskLevel.HIGH
        assert "urlhaus_payload_pattern_floor" in risk.applied_floors

    def test_payload_shape_with_weak_virustotal_stays_medium(self) -> None:
        results = {"VirusTotal": _ok("VirusTotal", {"malicious_count": 2, "total_engines": 90})}
        risk = _score(results, f"{_IP_URL}/bin.sh", IOCType.URL)
        assert risk.score == 45
        assert risk.level == RiskLevel.MEDIUM
        assert "urlhaus_payload_pattern_floor" not in risk.applied_floors


# ---------------------------------------------------------------------------
# 2. The benign-host allowlist never hides provider evidence
# ---------------------------------------------------------------------------

class TestAllowlistKeepsProviderEvidence:
    def test_google_forms_phishing_is_not_low(self) -> None:
        risk = _score(_forms_phishing(), _FORMS, IOCType.URL)
        assert risk.score == 50
        assert risk.level == RiskLevel.MEDIUM
        assert risk.evidence_strength == "moderate"
        floors = set(risk.applied_floors)
        assert {"benign_host_allowlist", "phishing_fraud_category",
                "phishing_fraud_plus_vt_floor"} <= floors

    def test_github_hosted_payload_with_many_detections_is_high(self) -> None:
        risk = _score(_github_payload(), _GITHUB_PAYLOAD, IOCType.URL)
        assert risk.score == 70
        assert risk.level == RiskLevel.HIGH
        assert "vt_detection_floor_70" in risk.applied_floors

    def test_allowlisted_host_still_gets_no_pattern_points(self) -> None:
        risk = _score(_github_payload(), _GITHUB_PAYLOAD, IOCType.URL)
        keys = {a.key for a in risk.score_adjustments}
        assert not keys & {"url_pattern_signals", "download_path", "binary_content_type",
                           "download_binary_content_type"}

    @pytest.mark.parametrize("malicious, total, floor_token, expected", [
        pytest.param(25, 90, "vt_detection_floor_70", 70, id="20-plus-detections"),
        pytest.param(12, 50, "vt_detection_floor_60", 60, id="ratio-above-20-percent"),
        pytest.param(19, 96, "vt_detection_floor_60", 60, id="nineteen-detections"),
        pytest.param(10, 90, "vt_detection_floor_60", 60, id="ten-detections"),
        pytest.param(10, 30, "vt_detection_floor_60", 60, id="ten-detections-of-few-engines"),
        pytest.param(9, 90, "vt_detection_floor_45", 45, id="nine-detections-at-10-percent"),
        pytest.param(8, 30, "vt_detection_floor_45", 45, id="ratio-above-10-percent"),
    ])
    def test_every_virustotal_floor_applies_on_an_allowlisted_host(
        self, malicious, total, floor_token, expected
    ) -> None:
        results = {"VirusTotal": _ok("VirusTotal", {"malicious_count": malicious, "total_engines": total})}
        risk = _score(results, "https://www.google.com/url?q=landing", IOCType.URL)
        assert risk.score == expected
        assert {"benign_host_allowlist", floor_token} <= set(risk.applied_floors)

    @pytest.mark.parametrize("malicious, level", [
        (4, RiskLevel.LOW), (5, RiskLevel.LOW), (9, RiskLevel.LOW), (10, RiskLevel.HIGH)])
    def test_ten_engines_make_a_url_high(self, malicious, level) -> None:
        results = {"VirusTotal": _ok("VirusTotal", {"malicious_count": malicious, "total_engines": 95})}
        risk = _score(results, "https://bad.example.org/page", IOCType.URL)
        assert risk.level == level
        assert ("vt_detection_floor_60" in risk.applied_floors) is (malicious >= 10)
        assert _reconciles(risk)

    def test_clean_allowlisted_host_stays_zero(self) -> None:
        risk = _score({"VirusTotal": _ok("VirusTotal", _VT_CLEAN)},
                      "https://github.com/someuser/tool/download.php", IOCType.URL)
        assert risk.score == 0
        assert risk.applied_floors == ["benign_host_allowlist"]

    @pytest.mark.parametrize("results, value", [
        pytest.param(_forms_phishing(), _FORMS, id="google-forms"),
        pytest.param(_github_payload(), _GITHUB_PAYLOAD, id="github-payload"),
    ])
    def test_reasons_only_claim_lifts_that_applied(self, results, value) -> None:
        risk = _score(results, value, IOCType.URL)
        keys = {a.key for a in risk.score_adjustments}
        if any("Provider kategorisi" in r for r in risk.reasons):
            assert keys & {"phishing_fraud_category", "malware_family_category",
                           "known_infection_source_category"}
        assert _reconciles(risk)


# ---------------------------------------------------------------------------
# 3. Clean, no verdict, failed and not configured stay distinct
# ---------------------------------------------------------------------------

class TestProviderStatesStayDistinct:
    def test_clean_answer_is_a_responding_provider_and_is_stated(self) -> None:
        risk = _score({"VirusTotal": _ok("VirusTotal", _VT_CLEAN)}, "203.0.113.20", IOCType.IPV4)
        assert risk.evidence_status == "complete"
        assert risk.provider_coverage["responded"] == 1
        assert any("0/90" in r for r in risk.reasons)

    @pytest.mark.parametrize("data", [
        pytest.param({"malicious_count": 0, "total_engines": 0}, id="no-engine-results"),
        pytest.param({}, id="empty-answer"),
        pytest.param(None, id="no-data"),
    ])
    def test_answer_without_verdict_is_not_a_clean_answer(self, data) -> None:
        risk = _score({"VirusTotal": _ok("VirusTotal", data)}, "203.0.113.20", IOCType.IPV4)
        assert risk.provider_coverage["responded"] == 0
        assert risk.provider_coverage["not_found"] == 1
        assert risk.evidence_status == "insufficient_data"
        assert risk.detection_confidence == 0.0
        assert not any("0/" in r for r in risk.reasons)

    def test_unreadable_engine_count_is_not_a_verdict(self) -> None:
        # Coverage only; the per-provider envelope expects the adapter's ints.
        _, counts, _ = RiskScorer._evidence_coverage(
            {"VirusTotal": _ok("VirusTotal", {"malicious_count": 0, "total_engines": "n/a"})}
        )
        assert counts == {"queried": 1, "responded": 0, "failed": 0, "not_found": 1}

    def test_no_engine_result_is_named_in_the_reasons(self) -> None:
        risk = _score({"VirusTotal": _ok("VirusTotal", {"malicious_count": 0, "total_engines": 0})},
                      "203.0.113.20", IOCType.IPV4)
        assert any("VirusTotal" in r and "verdict yok" in r for r in risk.reasons)

    @pytest.mark.parametrize("status", [
        ProviderStatus.ERROR, ProviderStatus.TIMEOUT, ProviderStatus.RATE_LIMITED,
    ])
    def test_failed_provider_is_unavailable_not_clean(self, status) -> None:
        risk = _score({"VirusTotal": _status("VirusTotal", status)}, "203.0.113.20", IOCType.IPV4)
        assert risk.provider_coverage["failed"] == 1
        assert risk.unavailable_providers == ["VirusTotal"]
        assert risk.evidence_status == "insufficient_data"
        assert risk.reasons == []

    def test_unconfigured_providers_are_absent_not_clean(self) -> None:
        # A provider without an API key is never queried, so it has no result.
        risk = _score({}, "203.0.113.20", IOCType.IPV4)
        assert risk.provider_coverage == {"queried": 0, "responded": 0, "failed": 0, "not_found": 0}
        assert risk.evidence_status == "insufficient_data"
        assert risk.reasons == []

    def test_the_four_states_produce_different_explanations(self) -> None:
        states = {
            "clean": {"VirusTotal": _ok("VirusTotal", _VT_CLEAN)},
            "no-verdict": {"VirusTotal": _ok("VirusTotal", {"total_engines": 0})},
            "failed": {"VirusTotal": _status("VirusTotal", ProviderStatus.ERROR)},
            "not-configured": {},
        }
        seen = set()
        for results in states.values():
            risk = _score(results, "203.0.113.20", IOCType.IPV4)
            seen.add((risk.evidence_status, tuple(sorted(risk.provider_coverage.items())),
                      tuple(risk.reasons)))
        assert len(seen) == len(states)


class TestNoEvidenceIsNotClean:
    @pytest.mark.parametrize("results", [
        pytest.param({}, id="nothing-queried"),
        pytest.param({"VirusTotal": _status("VirusTotal", ProviderStatus.TIMEOUT)}, id="timeout"),
        pytest.param({"VirusTotal": ProviderResult("VirusTotal", ProviderStatus.NOT_FOUND)}, id="not-found"),
    ])
    def test_missing_evidence_never_reads_as_a_clean_verdict(self, results) -> None:
        risk = _score(results, "example.org", IOCType.DOMAIN)
        assert risk.evidence_status == "insufficient_data"
        assert risk.evidence_strength == "none"
        assert not any("0/" in r or "temiz" in r.lower() for r in risk.reasons)


# ---------------------------------------------------------------------------
# 4. Conflicting sources are visible in the explanation
# ---------------------------------------------------------------------------

class TestConflictingSourcesAreExplained:
    def test_clean_virustotal_against_abuse_reports(self) -> None:
        results = {
            "VirusTotal": _ok("VirusTotal", _VT_CLEAN),
            "AbuseIPDB": _ok("AbuseIPDB", {
                "abuse_confidence_score": 100, "total_reports": 50, "is_tor": True}),
        }
        risk = _score(results, "185.220.101.9", IOCType.IPV4)
        assert risk.score == 25                       # AbuseIPDB envelope, unchanged
        assert risk.level == RiskLevel.MEDIUM
        assert risk.evidence_strength == "moderate"
        assert any(r.startswith("AbuseIPDB:") for r in risk.reasons)
        conflict = [r for r in risk.reasons if r.startswith("VirusTotal: 0/90")]
        assert conflict and "AbuseIPDB" in conflict[0] and "çelişiyor" in conflict[0]

    def test_clean_virustotal_against_otx_mentions(self) -> None:
        results = {
            "VirusTotal": _ok("VirusTotal", {"malicious_count": 0, "total_engines": 93}),
            "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 17}),
        }
        risk = _score(results, "https://example.com/", IOCType.URL)
        assert risk.score == 15                       # unchanged: OTX envelope only
        assert any("0/93" in r and "AlienVault OTX" in r for r in risk.reasons)

    def test_detections_against_benign_infrastructure_keep_both_sides(self) -> None:
        results = {
            "VirusTotal": _ok("VirusTotal", {"malicious_count": 30, "total_engines": 90}),
            "GreyNoise": _ok("GreyNoise", {"classification": "benign", "riot": True, "noise": False}),
        }
        risk = _score(results, "203.0.113.30", IOCType.IPV4)
        assert any("30/90" in r for r in risk.reasons)
        assert any("RIOT" in r for r in risk.reasons)

    def test_clean_virustotal_alone_is_not_called_a_conflict(self) -> None:
        risk = _score({"VirusTotal": _ok("VirusTotal", _VT_CLEAN)}, "203.0.113.20", IOCType.IPV4)
        assert not any("çelişiyor" in r for r in risk.reasons)


# ---------------------------------------------------------------------------
# 5. Components, bounds and the final score stay consistent
# ---------------------------------------------------------------------------

_ENVELOPE = {"virustotal": 35, "abuseipdb": 25, "otx": 15, "shodan": 10,
             "greynoise": 10, "zerobounce": 5}

_CONSISTENCY_CASES = [
    pytest.param({}, f"{_IP_URL}/index.html", IOCType.URL, id="pattern-only"),
    pytest.param({}, f"{_IP_URL}/loader.exe", IOCType.URL, id="pattern-triad"),
    pytest.param(_forms_phishing(), _FORMS, IOCType.URL, id="allowlisted-phishing"),
    pytest.param(_github_payload(), _GITHUB_PAYLOAD, IOCType.URL, id="allowlisted-payload"),
    pytest.param({
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 60, "suspicious_count": 9, "total_engines": 90,
            "categories": {"A": "known infection source", "B": "malware"}}),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 40}),
        "AbuseIPDB": _ok("AbuseIPDB", {"abuse_confidence_score": 100, "is_tor": True}),
    }, f"{_IP_URL}/bins/mozi.sh", IOCType.URL, id="everything-maxed-url"),
    pytest.param({
        "VirusTotal": _ok("VirusTotal", {"malicious_count": 70, "total_engines": 72}),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 30}),
    }, "b" * 64, IOCType.SHA256, id="hash-floor"),
    pytest.param({
        "VirusTotal": _ok("VirusTotal", _VT_CLEAN),
        "AbuseIPDB": _ok("AbuseIPDB", {"abuse_confidence_score": 100, "is_tor": True}),
        "Shodan": _ok("Shodan", {"ports": [22, 23, 3389, 445], "vulns": ["CVE-1", "CVE-2", "CVE-3"]}),
        "GreyNoise": _ok("GreyNoise", {"classification": "malicious", "noise": True}),
    }, "203.0.113.40", IOCType.IPV4, id="conflicting-ip"),
    pytest.param({
        "ZeroBounce": _ok("ZeroBounce", {
            "status": "spamtrap", "sub_status": "toxic", "domain_age_days": 1}),
    }, "a@example.org", IOCType.EMAIL, id="email-envelope-cap"),
]


class TestScoreConsistency:
    @pytest.mark.parametrize("results, value, ioc_type", _CONSISTENCY_CASES)
    def test_components_add_up_and_stay_in_bounds(self, results, value, ioc_type) -> None:
        risk = _score(results, value, ioc_type)
        assert _reconciles(risk), (risk.score, risk.breakdown, risk.score_adjustments)
        assert 0 <= risk.score <= 100
        assert risk.level == RiskLevel.from_score(risk.score)
        for field, cap in _ENVELOPE.items():
            assert 0 <= getattr(risk.breakdown, field) <= cap
        if risk.score > risk.breakdown.total():
            assert risk.calibration_note

    @pytest.mark.parametrize("results, value, ioc_type", _CONSISTENCY_CASES)
    def test_scoring_is_deterministic(self, results, value, ioc_type) -> None:
        first = _score(results, value, ioc_type)
        second = _score(results, value, ioc_type)
        assert (first.score, first.reasons, first.applied_floors) == (
            second.score, second.reasons, second.applied_floors)


# ---------------------------------------------------------------------------
# 6. Before / after: every changed decision is pinned here
# ---------------------------------------------------------------------------

# (inputs, before -> after). "before" is the pre-Phase-4 scorer on the same
# inputs; unchanged cases keep the same pair on purpose.
_BEFORE_AFTER = [
    pytest.param({}, f"{_IP_URL}/index.html", IOCType.URL, (65, "HIGH"), (20, "LOW"),
                 id="index-html-no-providers"),
    pytest.param({"VirusTotal": _ok("VirusTotal", _VT_CLEAN)}, f"{_IP_URL}/index.html",
                 IOCType.URL, (65, "HIGH"), (20, "LOW"), id="index-html-vt-clean"),
    pytest.param({}, f"{_IP_URL}/", IOCType.URL, (28, "MEDIUM"), (20, "LOW"), id="ip-port-root"),
    pytest.param({}, f"{_IP_URL}/i", IOCType.URL, (65, "HIGH"), (20, "LOW"), id="bare-i"),
    pytest.param({}, f"{_IP_URL}/loader.exe", IOCType.URL, (65, "HIGH"), (45, "MEDIUM"),
                 id="exe-no-providers"),
    pytest.param({"VirusTotal": _ok("VirusTotal", {"malicious_count": 8, "total_engines": 90})},
                 f"{_IP_URL}/bin.sh", IOCType.URL, (65, "HIGH"), (65, "HIGH"), id="sh-vt-8"),
    pytest.param(_forms_phishing(), _FORMS, IOCType.URL, (8, "LOW"), (50, "MEDIUM"),
                 id="google-forms-phishing"),
    pytest.param(_github_payload(), _GITHUB_PAYLOAD, IOCType.URL, (9, "LOW"), (70, "HIGH"),
                 id="github-payload"),
    pytest.param({"VirusTotal": _ok("VirusTotal", _VT_CLEAN)}, "https://github.com/",
                 IOCType.URL, (0, "LOW"), (0, "LOW"), id="github-clean"),
    pytest.param({
        "VirusTotal": _ok("VirusTotal", _VT_CLEAN),
        "AbuseIPDB": _ok("AbuseIPDB", {"abuse_confidence_score": 100, "total_reports": 50, "is_tor": True}),
    }, "185.220.101.9", IOCType.IPV4, (25, "MEDIUM"), (25, "MEDIUM"), id="conflict-ip"),
]


@pytest.mark.parametrize("results, value, ioc_type, before, after", _BEFORE_AFTER)
def test_decisions_before_and_after(results, value, ioc_type, before, after) -> None:
    risk = _score(results, value, ioc_type)
    assert (risk.score, risk.level.value) == after


# ---------------------------------------------------------------------------
# 7. The AI layer never changes the deterministic result
# ---------------------------------------------------------------------------

class _StubAI:
    enabled = True

    def __init__(self, outcome) -> None:
        self._outcome = outcome

    def analyse(self, *args, **kwargs):
        if isinstance(self._outcome, Exception):
            raise self._outcome
        return self._outcome

    def offline_analysis(self, risk_score, ioc_type=None):
        return AIAnalysis(summary="deterministic", ai_provider="none")


@pytest.mark.parametrize("outcome", [
    pytest.param(AIAnalysis(summary="Benign, risk 0/LOW.", why_malicious=[], ai_confidence=1.0,
                            ai_provider="groq"), id="narrative-claims-benign"),
    pytest.param(RuntimeError("model unavailable"), id="ai-failure"),
])
def test_ai_outcome_never_changes_the_risk_result(tmp_path, outcome) -> None:
    from ioc_enricher.enricher import IOCEnricher
    from ioc_enricher.utils.cache import Cache

    results = _forms_phishing()
    enricher = IOCEnricher(cache=Cache(cache_dir=tmp_path, enabled=False), ai_enabled=False)
    enricher._aggregator.query = lambda value, ioc_type: _forms_phishing()
    enricher._ai = _StubAI(outcome)

    result = enricher.enrich(_FORMS, use_cache=False)
    direct = _score(results, _FORMS, IOCType.URL)
    assert (result.risk_score.score, result.risk_score.level, result.risk_score.reasons,
            result.risk_score.applied_floors) == (
        direct.score, direct.level, direct.reasons, direct.applied_floors)
