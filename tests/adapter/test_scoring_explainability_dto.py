"""
DTO contract for score explainability, evidence coverage and MITRE basis.

All new fields are optional/additive: older results without them still map,
and existing fields keep their names and meaning.
"""
from __future__ import annotations

from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.mitre.mapper import MITREMapper
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import (
    EnrichmentResult,
    MITREEntry,
    ProviderResult,
    ProviderStatus,
    RiskLevel,
    RiskScore,
    ScoreBreakdown,
)
from ioc_enricher.web.mappers import to_enrichment_dto


def _ok(name, data):
    return ProviderResult(provider=name, status=ProviderStatus.SUCCESS, data=data)


def _result(results, value, ioc_type):
    return EnrichmentResult(
        ioc=value,
        ioc_type=ioc_type,
        provider_results=results,
        risk_score=RiskScorer().score(results, ioc_value=value, ioc_type=ioc_type),
        mitre_mappings=MITREMapper().map(ioc_type, results),
    )


def test_tor_case_dto_reconciles_and_reports_partial_coverage():
    results = {
        "AbuseIPDB": _ok("AbuseIPDB", {"abuse_confidence_score": 100,
                                       "total_reports": 409, "is_tor": True}),
        "VirusTotal": _ok("VirusTotal", {"malicious_count": 13, "suspicious_count": 4,
                                         "total_engines": 92}),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 50}),
        "Shodan": ProviderResult("Shodan", ProviderStatus.ERROR, error="HTTP 403"),
    }
    dto = to_enrichment_dto(_result(results, "185.220.101.1", IOCType.IPV4))
    risk = dto.risk
    adj = sum(a.points for a in (risk.score_adjustments or []))
    assert sum(risk.breakdown.values()) + adj == risk.score == 44
    assert risk.evidence_status == "partial"
    assert risk.provider_coverage == {"queried": 4, "responded": 3, "failed": 1, "not_found": 0}
    assert risk.unavailable_providers == ["Shodan"]
    mitre = {m.technique_id: m for m in dto.mitre}
    assert mitre["T1090"].basis == "contextual"
    assert mitre["T1090"].evidence
    assert "T1071" not in mitre


def test_url_floor_dto_exposes_itemised_adjustments():
    results = {
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 14, "suspicious_count": 1, "total_engines": 92,
            "categories": {"S": "phishing and fraud"},
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 2}),
    }
    dto = to_enrichment_dto(
        _result(results, "https://zoom.web-interviews.live/download.php", IOCType.URL)
    )
    risk = dto.risk
    assert risk.score_adjustments
    for item in risk.score_adjustments:
        assert item.key and item.label and isinstance(item.points, int)
    adj = sum(a.points for a in risk.score_adjustments)
    assert sum(risk.breakdown.values()) + adj == risk.score


def test_no_provider_dto_is_insufficient_data_but_level_unchanged():
    dto = to_enrichment_dto(_result({}, "security@example.com", IOCType.EMAIL))
    assert dto.risk.score == 0
    assert dto.risk.level == "LOW"
    assert dto.risk.evidence_status == "insufficient_data"
    assert dto.risk.score_adjustments is None


def test_legacy_result_without_new_fields_still_maps():
    legacy = EnrichmentResult(
        ioc="1.2.3.4",
        ioc_type=IOCType.IPV4,
        provider_results={},
        risk_score=RiskScore(score=10, level=RiskLevel.LOW, breakdown=ScoreBreakdown()),
        mitre_mappings=[MITREEntry("Recon", "T1595", "Active Scanning", "d")],
    )
    dto = to_enrichment_dto(legacy)
    assert dto.risk.evidence_status is None
    assert dto.risk.provider_coverage is None
    assert dto.mitre[0].basis == "reported"  # dataclass default
