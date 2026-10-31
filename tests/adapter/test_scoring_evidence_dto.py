"""
The web DTO carries the Phase 4 scoring decisions unchanged: provider
evidence on an allow-listed host, a VirusTotal answer without a verdict and a
provider disagreement all reach API clients with a reconciling breakdown.
"""
from __future__ import annotations

from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.mitre.mapper import MITREMapper
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import EnrichmentResult, ProviderResult, ProviderStatus
from ioc_enricher.web.mappers import to_enrichment_dto

_FORMS = "https://docs.google.com/forms/d/e/1FAIpQLSf-example/viewform"


def _ok(name, data):
    return ProviderResult(provider=name, status=ProviderStatus.SUCCESS, data=data)


def _dto(results, value, ioc_type):
    return to_enrichment_dto(EnrichmentResult(
        ioc=value,
        ioc_type=ioc_type,
        provider_results=results,
        risk_score=RiskScorer().score(results, ioc_value=value, ioc_type=ioc_type),
        mitre_mappings=MITREMapper().map(ioc_type, results),
    ))


def _reconciles(risk) -> bool:
    adjustments = sum(a.points for a in (risk.score_adjustments or []))
    return sum((risk.breakdown or {}).values()) + adjustments == risk.score


def test_allowlisted_phishing_reaches_the_client_with_its_floors():
    dto = _dto({
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 9, "suspicious_count": 1, "total_engines": 94,
            "categories": {"Fortinet": "phishing", "Sophos": "phishing and fraud"},
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 2}),
    }, _FORMS, IOCType.URL)
    assert dto.risk.level == "MEDIUM"
    assert {"benign_host_allowlist", "phishing_fraud_plus_vt_floor"} <= set(dto.risk.applied_floors)
    assert _reconciles(dto.risk)


def test_virustotal_without_verdict_is_reported_as_no_answer():
    dto = _dto({"VirusTotal": _ok("VirusTotal", {"malicious_count": 0, "total_engines": 0})},
               "203.0.113.20", IOCType.IPV4)
    assert dto.risk.evidence_status == "insufficient_data"
    assert dto.risk.provider_coverage == {"queried": 1, "responded": 0, "failed": 0, "not_found": 1}


def test_provider_disagreement_is_in_the_client_reasons():
    dto = _dto({
        "VirusTotal": _ok("VirusTotal", {"malicious_count": 0, "total_engines": 90}),
        "AbuseIPDB": _ok("AbuseIPDB", {"abuse_confidence_score": 100, "total_reports": 50}),
    }, "203.0.113.9", IOCType.IPV4)
    assert dto.risk.level == "MEDIUM"
    assert any("0/90" in r and "AbuseIPDB" in r for r in dto.risk.reasons)
    assert _reconciles(dto.risk)
