"""
VirusTotal count floors for IP / domain IOCs, the low-ratio hash floor and the
"unknown hash / URL" verdict.

A live check with 45 researched indicators showed listed C2 addresses staying
at 21-47 points: hashes and URLs had evidence floors, IPs and domains none.
The owner approved the floors, their exceptions and the thresholds below.
"""
from __future__ import annotations

import pytest

from ioc_enricher.core.analyzer import AIAnalyzer
from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import (
    EnrichmentResult, ProviderResult, ProviderStatus, RiskLevel,
)
from ioc_enricher.reports.generator import ReportGenerator
from ioc_enricher.web.audience import EVERYDAY, everyday_markdown, shape_for_audience
from ioc_enricher.web.mappers import to_enrichment_dto

IP, DOMAIN = "45.9.148.108", "bad.example.org"
SHA = "a" * 64


def _ok(name, **data):
    return ProviderResult(name, ProviderStatus.SUCCESS, data)


def _vt(malicious, total=92, **extra):
    return _ok("VirusTotal", malicious_count=malicious, suspicious_count=0,
               total_engines=total, **extra)


def _score(value, kind, *results):
    return RiskScorer().score({r.provider: r for r in results}, ioc_value=value, ioc_type=kind)


def _reconciles(risk):
    return risk.breakdown.total() + sum(a.points for a in risk.score_adjustments) == risk.score


# --- thresholds ------------------------------------------------------------------

@pytest.mark.parametrize("value,kind", [
    (IP, IOCType.IPV4), ("2001:db8::5", IOCType.IPV6), (DOMAIN, IOCType.DOMAIN)])
@pytest.mark.parametrize("malicious,score,level", [
    (4, 1, RiskLevel.LOW), (5, 35, RiskLevel.MEDIUM),
    (9, 35, RiskLevel.MEDIUM), (10, 60, RiskLevel.HIGH),
    (19, 60, RiskLevel.HIGH), (20, 60, RiskLevel.HIGH),  # 20+ needs a second source
])
def test_virustotal_alone(value, kind, malicious, score, level):
    risk = _score(value, kind, _vt(malicious))
    assert (risk.score, risk.level) == (score, level)
    assert _reconciles(risk)
    applied = malicious >= 5
    assert ("network_vt_floor" in risk.applied_floors) is applied
    assert any(a.key == "network_vt_floor" for a in risk.score_adjustments) is applied


@pytest.mark.parametrize("malicious,confidence,score", [
    (9, 90, 35), (10, 89, 60), (10, 90, 70), (19, 90, 70), (20, 89, 60), (20, 90, 85)])
def test_abuseipdb_as_second_source(malicious, confidence, score):
    risk = _score(IP, IOCType.IPV4, _vt(malicious),
                  _ok("AbuseIPDB", abuse_confidence_score=confidence, total_reports=9))
    assert risk.score == score
    assert _reconciles(risk)


# OTX pulses corroborate a domain from 5 / 10 engines on. Clean IPs collect many
# pulses too, so for an IP they count only from 20 engines on.
@pytest.mark.parametrize("malicious,pulses,ip_score,domain_score", [
    (4, 4, 10, 10), (4, 5, 10, 10), (4, 10, 13, 13),
    (5, 4, 35, 35), (5, 5, 35, 60), (9, 4, 35, 35), (9, 5, 35, 60),
    (9, 9, 35, 60), (9, 10, 35, 60),
    (10, 0, 60, 60), (10, 4, 60, 60), (10, 5, 60, 60), (10, 9, 60, 60), (10, 10, 60, 85),
    (19, 9, 60, 60), (19, 10, 60, 85), (20, 9, 60, 60), (20, 10, 85, 85),
])
@pytest.mark.parametrize("value,kind", [
    (IP, IOCType.IPV4), ("2001:db8::5", IOCType.IPV6), (DOMAIN, IOCType.DOMAIN)])
def test_otx_as_second_source(value, kind, malicious, pulses, ip_score, domain_score):
    risk = _score(value, kind, _vt(malicious), _ok("AlienVault OTX", pulse_count=pulses))
    assert risk.score == (domain_score if kind is IOCType.DOMAIN else ip_score)
    assert _reconciles(risk)


@pytest.mark.parametrize("malicious,pulses,level", [
    (9, 5, RiskLevel.HIGH), (10, 10, RiskLevel.CRITICAL)])
def test_a_domain_lifted_with_otx_says_so(malicious, pulses, level):
    risk = _score(DOMAIN, IOCType.DOMAIN, _vt(malicious), _ok("AlienVault OTX", pulse_count=pulses))
    assert risk.level == level and risk.applied_floors == ["network_vt_floor"]
    assert risk.evidence_strength == ("strong" if level == RiskLevel.CRITICAL else "moderate")
    assert any("OTX" in r and "taban" in r for r in risk.reasons)


@pytest.mark.parametrize("status", [
    ProviderStatus.ERROR, ProviderStatus.TIMEOUT, ProviderStatus.RATE_LIMITED, ProviderStatus.NOT_FOUND])
def test_a_silent_otx_lifts_no_domain(status):
    silent = ProviderResult("AlienVault OTX", status, {"pulse_count": 50}, error="x")
    assert _score(DOMAIN, IOCType.DOMAIN, _vt(9), silent).score == 35
    assert _score(DOMAIN, IOCType.DOMAIN, _vt(10), silent).score == 60


def test_a_floor_never_lowers_a_higher_score():
    risk = _score(IP, IOCType.IPV4, _vt(9, total=10),
                  _ok("AbuseIPDB", abuse_confidence_score=100, total_reports=9))
    assert risk.score == 56
    assert risk.applied_floors == [] and risk.score_adjustments == []


def test_floored_verdict_is_not_called_weak_evidence():
    assert _score(DOMAIN, IOCType.DOMAIN, _vt(12)).evidence_strength == "moderate"
    risk = _score(DOMAIN, IOCType.DOMAIN, _vt(22), _ok("AlienVault OTX", pulse_count=44))
    assert risk.evidence_strength == "strong" and risk.detection_confidence >= 0.5


# --- exceptions ------------------------------------------------------------------

@pytest.mark.parametrize("malicious", [5, 14, 25])
def test_tor_exit_nodes_keep_their_score(malicious):
    risk = _score(IP, IOCType.IPV4, _vt(malicious),
                  _ok("AbuseIPDB", abuse_confidence_score=100, total_reports=9, is_tor=True))
    assert risk.score == risk.breakdown.total()
    assert risk.applied_floors == []
    assert risk.requires_human_review is False


@pytest.mark.parametrize("trusted", [
    _ok("CrowdSec", reputation="safe", false_positives=[]),
    _ok("AbuseIPDB", abuse_confidence_score=0, total_reports=3, is_whitelisted=True),
])
def test_trusted_infrastructure_is_sent_to_a_human_instead(trusted):
    risk = _score(IP, IOCType.IPV4, _vt(12), trusted)
    assert risk.score == risk.breakdown.total() and risk.applied_floors == []
    assert risk.requires_human_review is True
    assert any("insan incelemesi" in r for r in risk.reasons)
    assert AIAnalyzer(enabled=False).offline_analysis(risk).requires_human_review is True

    below = _score(IP, IOCType.IPV4, _vt(4), trusted)
    assert below.requires_human_review is False


# --- hashes ----------------------------------------------------------------------

@pytest.mark.parametrize("malicious,score", [(9, 4), (10, 55)])
def test_low_ratio_hash_floor(malicious, score):
    risk = _score(SHA, IOCType.SHA256, _vt(malicious, total=70))
    assert risk.score == score
    assert ("hash_evidence_floor" in risk.applied_floors) is (malicious >= 10)


_MISSING = ProviderResult("VirusTotal", ProviderStatus.NOT_FOUND, error="not found")


@pytest.mark.parametrize("pulses", [0, 1])
def test_a_hash_without_a_virustotal_record_is_unknown(pulses):
    risk = _score(SHA, IOCType.SHA256, _MISSING, _ok("AlienVault OTX", pulse_count=pulses))
    assert risk.evidence_status == "insufficient_data"
    assert risk.verdict == "UNKNOWN" and risk.level == RiskLevel.LOW
    assert risk.no_known_threat is False


def test_a_hash_virustotal_calls_clean_is_not_unknown():
    risk = _score(SHA, IOCType.SHA256, _vt(0, total=70), _ok("AlienVault OTX", pulse_count=0))
    assert risk.evidence_status == "complete" and risk.verdict == "LOW"
    assert risk.no_known_threat is True


def _result(*results, value=SHA, kind=IOCType.SHA256):
    provider_results = {r.provider: r for r in results}
    risk = RiskScorer().score(provider_results, ioc_value=value, ioc_type=kind)
    return EnrichmentResult(ioc=value, ioc_type=kind, provider_results=provider_results,
                            risk_score=risk, mitre_mappings=[],
                            ai_analysis=AIAnalyzer(enabled=False).offline_analysis(risk, ioc_type=kind))


def test_unknown_is_the_same_in_every_output():
    result = _result(_MISSING, _ok("AlienVault OTX", pulse_count=1))
    dto = to_enrichment_dto(result)
    assert dto.risk.verdict == "UNKNOWN"
    everyday = shape_for_audience(dto, EVERYDAY)
    assert everyday.risk.verdict == "UNKNOWN" and everyday.risk.no_known_threat is False
    text = everyday_markdown(everyday)
    assert "Bilinmiyor" in text and "Düşük" not in text

    assert result.to_dict()["risk_assessment"]["verdict"] == "UNKNOWN"
    reporter = ReportGenerator()
    for out in (reporter.to_terminal(result), reporter.to_markdown(result), reporter.to_table(result)):
        assert "UNKNOWN" in out
        assert "no provider returned usable data" not in out  # OTX did answer
    assert "hiçbir provider" not in result.ai_analysis.summary


# A URL VirusTotal has not judged is in the same position as such a hash.
URL = "https://www.example.org/page"


@pytest.mark.parametrize("vt", [_MISSING, _vt(0, total=0)], ids=["no-record", "no-engine"])
@pytest.mark.parametrize("pulses", [0, 2])
def test_a_url_virustotal_has_not_judged_is_unknown(vt, pulses):
    risk = _score(URL, IOCType.URL, vt, _ok("AlienVault OTX", pulse_count=pulses))
    assert risk.evidence_status == "insufficient_data"
    assert risk.verdict == "UNKNOWN" and risk.level == RiskLevel.LOW
    assert risk.no_known_threat is False


def test_a_url_virustotal_calls_clean_stays_low():
    risk = _score(URL, IOCType.URL, _vt(0, total=93), _ok("AlienVault OTX", pulse_count=0))
    assert (risk.score, risk.verdict, risk.evidence_status) == (0, "LOW", "complete")
    assert risk.no_known_threat is True


def test_a_url_above_low_is_not_unknown_without_engines():
    risk = _score(URL, IOCType.URL, _vt(0, total=0, categories=["phishing"]),
                  _ok("AlienVault OTX", pulse_count=50))
    assert risk.level != RiskLevel.LOW
    assert risk.verdict == risk.level.value and risk.evidence_status == "complete"


@pytest.mark.parametrize("value,kind", [(IP, IOCType.IPV4), (DOMAIN, IOCType.DOMAIN)])
def test_an_ip_or_domain_without_a_virustotal_record_stays_low(value, kind):
    risk = _score(value, kind, _MISSING, _ok("AlienVault OTX", pulse_count=0))
    assert (risk.verdict, risk.evidence_status) == ("LOW", "complete")


def test_an_unknown_url_is_not_called_a_hash():
    result = _result(_MISSING, _ok("AlienVault OTX", pulse_count=1), value=URL, kind=IOCType.URL)
    reporter = ReportGenerator()
    for out in (reporter.to_terminal(result), reporter.to_markdown(result)):
        assert "UNKNOWN" in out and "this hash" not in out
    assert "VirusTotal" in result.ai_analysis.summary and "bu hash" not in result.ai_analysis.summary
    actions = " ".join(map(str, result.ai_analysis.recommendations))
    assert "URL'yi daha sonra yeniden sorgulayın" in actions and "Hash'i" not in actions


@pytest.mark.parametrize("reputation,word", [
    ("malicious", "zararlı"), ("suspicious", "şüpheli"), ("safe", "güvenli"), ("benign", "zararsız")])
def test_the_crowdsec_reason_is_turkish(reputation, word):
    risk = _score(IP, IOCType.IPV4, _ok("CrowdSec", reputation=reputation))
    assert f"CrowdSec: IP {word} olarak sınıflandırıldı." in risk.reasons
    assert f"CrowdSec.reputation={reputation}" in risk.active_data_points  # the raw value


# --- "no known threat" -------------------------------------------------------------

@pytest.mark.parametrize("vt,expected", [
    (_vt(0), True), (_vt(1), False), (_MISSING, False),
    (ProviderResult("VirusTotal", ProviderStatus.ERROR, error="HTTP 500"), False),
    (ProviderResult("VirusTotal", ProviderStatus.RATE_LIMITED, error="quota"), False),
])
def test_no_known_threat_needs_a_clean_virustotal_answer(vt, expected):
    risk = _score(IP, IOCType.IPV4, vt, _ok("AbuseIPDB", abuse_confidence_score=0, total_reports=0))
    assert risk.no_known_threat is expected


def test_no_known_threat_needs_virustotal_at_all():
    risk = _score(IP, IOCType.IPV4, _ok("AbuseIPDB", abuse_confidence_score=0, total_reports=0))
    assert risk.no_known_threat is False


# --- known internet scanners -------------------------------------------------------

def _abuse(domain=None, confidence=100, **extra):
    return _ok("AbuseIPDB", abuse_confidence_score=confidence, total_reports=9,
               domain=domain, **extra)


@pytest.mark.parametrize("domain", [
    "censys.com", "shadowserver.org", "modat.io", "scan.censys.com", "CENSYS.COM", "censys.com."])
def test_known_scanners_get_no_floor_but_a_human_review(domain):
    results = (_vt(12), _abuse(domain), _ok("AlienVault OTX", pulse_count=50))
    risk = _score(IP, IOCType.IPV4, *results)
    # The live values of the Censys and Shadowserver addresses: provider points stay.
    assert (risk.score, risk.level) == (44, RiskLevel.MEDIUM)
    assert risk.score == risk.breakdown.total()
    assert risk.applied_floors == [] and risk.score_adjustments == []
    assert risk.requires_human_review is True and risk.no_known_threat is False
    reason = next(r for r in risk.reasons if "Bilinen internet tarayıcısı" in r)
    assert "70" in reason and "uygulanmadı" in reason and "insan incelemesi gerekli" in reason


@pytest.mark.parametrize("domain", [
    "notcensys.com", "censys.com.evil.com", "censys.co", "com", "", None, 7, ["censys.com"]])
def test_lookalike_domains_keep_the_floor(domain):
    risk = _score(IP, IOCType.IPV4, _vt(12), _abuse(domain))
    assert risk.score == 70 and risk.applied_floors == ["network_vt_floor"]
    assert risk.requires_human_review is False


def test_only_the_abuseipdb_domain_field_counts():
    risk = _score(
        IP, IOCType.IPV4, _vt(12),
        _abuse("evil.example", hostnames=["1.censys-scanner.com", "scan.shadowserver.org", "censys.com"],
               isp="Censys, Inc."),
        _ok("AlienVault OTX", pulse_count=3, tags=["censys.com"], domain="censys.com"),
    )
    assert risk.score == 70 and risk.requires_human_review is False


@pytest.mark.parametrize("status", [
    ProviderStatus.ERROR, ProviderStatus.TIMEOUT, ProviderStatus.RATE_LIMITED, ProviderStatus.NOT_FOUND])
def test_no_scanner_exception_without_an_abuseipdb_answer(status):
    silent = ProviderResult("AbuseIPDB", status, {"domain": "censys.com"}, error="x")
    for results in ((_vt(12), silent), (_vt(12),)):
        risk = _score(IP, IOCType.IPV4, *results)
        assert risk.score == 60 and risk.requires_human_review is False


def test_a_scanner_below_the_floor_is_not_flagged():
    risk = _score(IP, IOCType.IPV4, _vt(4), _abuse("censys.com"))
    assert risk.requires_human_review is False


# --- the review flag in every text output ---------------------------------------------

@pytest.mark.parametrize("with_ai", [True, False])
def test_the_review_flag_is_shown_with_and_without_ai(with_ai):
    result = _result(_vt(12), _abuse("censys.com"), value=IP, kind=IOCType.IPV4)
    if not with_ai:
        result.ai_analysis = None
    reporter = ReportGenerator()
    assert "HUMAN REVIEW" in reporter.to_terminal(result)
    table = next(x for x in reporter.to_table(result).split("\n") if "Human Review Required" in x)
    assert "YES" in table
    markdown = reporter.to_markdown(result)
    assert "| **Human Review Required** | ⚠️ YES |" in markdown
    assert "**Human review recommended**" in markdown


def test_the_batch_line_asks_for_a_review():
    import importlib
    cli = importlib.import_module("ioc_enricher.cli.main")
    result = _result(_vt(12), _ok("CrowdSec", reputation="benign"), value=IP, kind=IOCType.IPV4)
    result.ai_analysis = None
    assert "human review required" in cli._evidence_note(result)
    clean = _result(_vt(0), value=IP, kind=IOCType.IPV4)
    assert cli._evidence_note(clean) == ""
    assert cli._batch_icon(result) == "⚠️" and cli._batch_icon(clean) == "✅"


# --- "no known threat" and the other sources ---------------------------------------------

@pytest.mark.parametrize("other,score,expected", [
    (_abuse(confidence=80), 20, False),
    (_abuse(confidence=1), 0, False),
    (_abuse(confidence=0), 0, True),
    (_abuse(confidence=0, is_tor=True), 5, False),
    (_ok("CrowdSec", reputation="malicious"), 10, False),
    (_ok("CrowdSec", reputation="suspicious"), 3, False),
    (_ok("CrowdSec", reputation="known"), 0, True),
    (_ok("CrowdSec", reputation="safe", false_positives=[]), 0, True),
    (_ok("AlienVault OTX", pulse_count=50), 15, True),  # mentions, not a verdict
])
def test_an_adverse_signal_hides_no_known_threat_but_keeps_the_score(other, score, expected):
    risk = _score(IP, IOCType.IPV4, _vt(0), other)
    assert (risk.score, risk.level) == (score, RiskLevel.LOW)
    assert risk.no_known_threat is expected


# --- why a person has to look, in every view -----------------------------------------------

@pytest.mark.parametrize("results,cause", [
    ((_vt(12), _abuse("censys.com")), "scanner"),
    ((_vt(12), _ok("CrowdSec", reputation="benign")), "conflict"),
    ((_vt(12), _abuse(confidence=0, is_whitelisted=True)), "conflict"),
    ((_vt(12), _abuse("censys.com"), _ok("CrowdSec", reputation="benign")), "conflict"),  # both
    ((_vt(12), _abuse("evil.example")), None),
    ((_vt(4), _abuse("censys.com")), None),
])
def test_review_cause_reaches_the_everyday_view(results, cause):
    result = _result(*results, value=IP, kind=IOCType.IPV4)
    assert result.risk_score.review_cause == cause
    assert result.risk_score.requires_human_review is (cause is not None)
    assert result.to_dict()["risk_assessment"]["review_cause"] == cause
    everyday = shape_for_audience(to_enrichment_dto(result), EVERYDAY)
    assert everyday.risk.review_cause == cause
    assert everyday.risk.reasons == []  # the technical reasons stay hidden
    text = everyday_markdown(everyday)
    assert ("bilinen bir internet tarayıcısı" in text) is (cause == "scanner")
    assert ("kaynaklar çelişiyor" in text) is (cause == "conflict")


@pytest.mark.parametrize("value,kind", [
    (IP, IOCType.IPV4), (DOMAIN, IOCType.DOMAIN), (SHA, IOCType.SHA256),
    ("https://example.org/", IOCType.URL)])
@pytest.mark.parametrize("suspicious,expected", [(0, True), (1, False)])
def test_a_suspicious_engine_hides_no_known_threat(value, kind, suspicious, expected):
    vt = _ok("VirusTotal", malicious_count=0, suspicious_count=suspicious, total_engines=92)
    risk = _score(value, kind, vt)
    assert (risk.score, risk.level) == (0, RiskLevel.LOW)
    assert risk.no_known_threat is expected
