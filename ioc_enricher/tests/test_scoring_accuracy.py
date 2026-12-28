"""
Scoring / MITRE / fallback accuracy regressions.

Fixtures mirror two live observations (no real provider calls):

* Case A — ``https://example.com/``: VT 0/93 malicious (63 harmless,
  reputation -346) + 17 OTX pulses. Previously 35/100 MEDIUM with only
  "OTX +15" visible: the URL-mode OTX bump (+20) re-counted the same pulses.
* Case B — ``185.220.101.1``: AbuseIPDB 100% / 409 reports / Tor exit,
  VT 13/92 malicious + 4 suspicious, 50 OTX pulses, CrowdSec unknown,
  Shodan HTTP 403. 44/100 MEDIUM is intentional (see test docstrings).
"""
from __future__ import annotations

import pytest

from ioc_enricher.core.analyzer import AIAnalyzer
from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.mitre.mapper import MITREMapper
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import (
    EnrichmentResult,
    ProviderResult,
    ProviderStatus,
    RiskLevel,
)


def _ok(name: str, data: dict) -> ProviderResult:
    return ProviderResult(provider=name, status=ProviderStatus.SUCCESS, data=data)


def _err(name: str, msg: str = "HTTP 403") -> ProviderResult:
    return ProviderResult(provider=name, status=ProviderStatus.ERROR, error=msg)


def case_a() -> dict:
    return {
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 0, "suspicious_count": 0,
            "harmless_count": 63, "undetected_count": 30,
            "total_engines": 93, "reputation": -346, "categories": {},
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 17}),
    }


def case_b() -> dict:
    return {
        "AbuseIPDB": _ok("AbuseIPDB", {
            "abuse_confidence_score": 100, "total_reports": 409, "is_tor": True,
        }),
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 13, "suspicious_count": 4, "total_engines": 92,
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 50}),
        "CrowdSec": _ok("CrowdSec", {"reputation": "unknown"}),
        "Shodan": _err("Shodan", "HTTP 403"),
    }


def _reconciles(risk) -> bool:
    adj = sum(a.points for a in risk.score_adjustments)
    return risk.breakdown.total() + adj == risk.score


# ---------------------------------------------------------------------------
# Case A — generic URL with OTX mentions only
# ---------------------------------------------------------------------------

class TestCaseAGenericUrl:

    def _score(self):
        return RiskScorer().score(
            case_a(), ioc_value="https://example.com/", ioc_type=IOCType.URL
        )

    def test_otx_pulses_are_not_counted_twice(self):
        risk = self._score()
        assert risk.breakdown.otx == 15
        assert risk.score == 15
        assert risk.level == RiskLevel.LOW
        assert "otx_pulses_high" not in risk.applied_floors

    def test_score_reconciles_with_contributions(self):
        risk = self._score()
        assert risk.score_adjustments == []
        assert _reconciles(risk)
        assert risk.calibration_note is None

    def test_otx_mentions_alone_are_weak_evidence(self):
        risk = self._score()
        assert risk.evidence_strength == "weak"
        assert risk.detection_confidence <= 0.25

    def test_no_c2_technique_without_c2_evidence(self):
        entries = MITREMapper().map(IOCType.URL, case_a())
        assert "T1071" not in [e.technique_id for e in entries]

    def test_otx_bump_still_applies_with_independent_corroboration(self):
        results = case_a()
        results["VirusTotal"].data["malicious_count"] = 3
        risk = RiskScorer().score(
            results, ioc_value="https://example.com/", ioc_type=IOCType.URL
        )
        assert "otx_pulses_high" in risk.applied_floors
        assert any(a.key == "otx_pulses_high" and a.points == 20
                   for a in risk.score_adjustments)
        assert _reconciles(risk)


# ---------------------------------------------------------------------------
# Case B — Tor exit node with strong reputation signals
# ---------------------------------------------------------------------------

class TestCaseBTorExit:

    def _score(self, results=None):
        return RiskScorer().score(
            results or case_b(), ioc_value="185.220.101.1", ioc_type=IOCType.IPV4
        )

    def test_score_is_unchanged_and_fully_explained(self):
        """44 = AbuseIPDB 25 (cap; Tor bonus absorbed) + OTX 15 (cap) + VT 4
        (int(13/92*35)). Intentional: no IP-mode VT floor exists, and the
        owner did not approve changing IP calibration."""
        risk = self._score()
        assert risk.score == 44
        assert risk.level == RiskLevel.MEDIUM
        assert (risk.breakdown.abuseipdb, risk.breakdown.otx,
                risk.breakdown.virustotal) == (25, 15, 4)
        assert risk.score_adjustments == []
        assert _reconciles(risk)
        assert risk.evidence_strength == "strong"

    def test_shodan_403_does_not_affect_score(self):
        without_shodan = case_b()
        del without_shodan["Shodan"]
        assert self._score().score == self._score(without_shodan).score

    def test_shodan_403_marks_partial_coverage(self):
        risk = self._score()
        assert risk.evidence_status == "partial"
        assert risk.provider_coverage == {
            "queried": 5, "responded": 3, "failed": 1,
            "not_found": 1,  # CrowdSec "unknown" is no verdict
        }

    def test_mitre_does_not_claim_c2_and_qualifies_tor(self):
        entries = MITREMapper().map(IOCType.IPV4, case_b())
        by_id = {e.technique_id: e for e in entries}
        assert "T1071" not in by_id
        assert by_id["T1090"].basis == "contextual"
        assert "Tor" in by_id["T1090"].evidence


# ---------------------------------------------------------------------------
# Missing data vs low risk
# ---------------------------------------------------------------------------

class TestEvidenceStatus:

    def test_no_provider_results_is_insufficient_data(self):
        risk = RiskScorer().score(
            {}, ioc_value="security@example.com", ioc_type=IOCType.EMAIL
        )
        # Score/level semantics preserved for API compatibility …
        assert risk.score == 0 and risk.level == RiskLevel.LOW
        # … but the absence of evidence is explicit.
        assert risk.evidence_status == "insufficient_data"
        assert risk.provider_coverage["responded"] == 0
        assert risk.detection_confidence == 0.0

    def test_all_providers_failed_is_insufficient_data(self):
        risk = RiskScorer().score(
            {"Shodan": _err("Shodan"), "VirusTotal": _err("VirusTotal", "HTTP 429")},
            ioc_value="8.8.8.8", ioc_type=IOCType.IPV4,
        )
        assert risk.evidence_status == "insufficient_data"
        assert risk.provider_coverage["failed"] == 2

    def test_not_found_is_a_valid_answer(self):
        risk = RiskScorer().score(
            {"VirusTotal": ProviderResult("VirusTotal", ProviderStatus.NOT_FOUND)},
            ioc_value="8.8.8.8", ioc_type=IOCType.IPV4,
        )
        assert risk.evidence_status == "insufficient_data"
        assert risk.provider_coverage["not_found"] == 1

    def test_all_succeeded_is_complete(self):
        risk = RiskScorer().score(
            {"VirusTotal": _ok("VirusTotal", {"malicious_count": 0, "total_engines": 90})},
            ioc_value="8.8.8.8", ioc_type=IOCType.IPV4,
        )
        assert risk.evidence_status == "complete"


# ---------------------------------------------------------------------------
# Reconciliation across all calibration paths
# ---------------------------------------------------------------------------

def _hash_strong():
    return {
        "VirusTotal": _ok("VirusTotal", {"malicious_count": 65, "total_engines": 75}),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 30}),
    }


def _zoom_phishing():
    return {
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 14, "suspicious_count": 1, "total_engines": 92,
            "categories": {"A": "suspicious", "B": "phishing and fraud",
                           "C": "newly registered websites"},
            "status": 200, "content_type": "application/octet-stream",
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 2}),
    }


def _urlhaus_payload():
    return {
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 25, "total_engines": 90,
            "categories": {"A": "known infection source"},
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 40}),
        "AbuseIPDB": _ok("AbuseIPDB", {"abuse_confidence_score": 100}),
    }


@pytest.mark.parametrize("results,value,ioc_type", [
    (case_a(), "https://example.com/", IOCType.URL),
    (case_b(), "185.220.101.1", IOCType.IPV4),
    (_hash_strong(), "a" * 64, IOCType.SHA256),
    (_zoom_phishing(), "https://zoom.web-interviews.live/download.php", IOCType.URL),
    (_urlhaus_payload(), "http://203.0.113.5:8080/bins/mozi.sh", IOCType.URL),
    ({}, "https://github.com/x", IOCType.URL),
])
def test_contributions_always_reconcile(results, value, ioc_type):
    risk = RiskScorer().score(results, ioc_value=value, ioc_type=ioc_type)
    assert _reconciles(risk), (risk.score, risk.breakdown, risk.score_adjustments)
    if risk.score > risk.breakdown.total():
        assert risk.score_adjustments
        assert risk.calibration_note


# ---------------------------------------------------------------------------
# MITRE evidence proportionality
# ---------------------------------------------------------------------------

class TestMitreEvidence:

    def test_vt_c2_category_maps_t1071_as_reported(self):
        results = {"VirusTotal": _ok("VirusTotal", {
            "malicious_count": 5, "total_engines": 90,
            "categories": {"Vendor": "command and control"},
        })}
        entries = MITREMapper().map(IOCType.IPV4, results)
        c2 = [e for e in entries if e.technique_id == "T1071"]
        assert c2 and c2[0].basis == "reported"
        assert "VirusTotal" in c2[0].evidence

    def test_otx_pulse_name_mentioning_c2_maps_t1071(self):
        results = {"AlienVault OTX": _ok("AlienVault OTX", {
            "pulse_count": 3,
            "pulse_references": [{"name": "Cobalt Strike C2 servers", "author": "x"}],
        })}
        entries = MITREMapper().map(IOCType.IPV4, results)
        assert "T1071" in [e.technique_id for e in entries]

    def test_domain_with_pulses_does_not_claim_dynamic_resolution(self):
        results = {"AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 40})}
        assert MITREMapper().map(IOCType.DOMAIN, results) == []

    def test_dynamic_dns_category_maps_t1568(self):
        results = {"VirusTotal": _ok("VirusTotal", {
            "malicious_count": 0, "total_engines": 90,
            "categories": {"Vendor": "dynamic dns"},
        })}
        entries = MITREMapper().map(IOCType.DOMAIN, results)
        assert [e.technique_id for e in entries] == ["T1568"]

    def test_abuse_confidence_alone_does_not_claim_c2(self):
        results = {"AbuseIPDB": _ok("AbuseIPDB", {"abuse_confidence_score": 100})}
        assert MITREMapper().map(IOCType.IPV4, results) == []

    def test_abuseipdb_report_categories_map_reported_techniques(self):
        results = {"AbuseIPDB": _ok("AbuseIPDB", {
            "abuse_confidence_score": 100, "categories": [18, 22, 14],
        })}
        by_id = {e.technique_id: e for e in MITREMapper().map(IOCType.IPV4, results)}
        assert by_id["T1110"].basis == "reported"
        assert by_id["T1595"].basis == "reported"

    def test_crowdsec_scanning_is_observed(self):
        results = {"CrowdSec": _ok("CrowdSec", {
            "reputation": "malicious", "behaviors": [{"name": "http:scan", "label": "HTTP Scan"}],
        })}
        entries = MITREMapper().map(IOCType.IPV4, results)
        assert [(e.technique_id, e.basis) for e in entries] == [("T1595", "observed")]

    def test_every_entry_has_basis_and_evidence(self):
        results = case_b()
        results["Shodan"] = _ok("Shodan", {"ports": [22], "vulns": ["CVE-2021-1"]})
        for e in MITREMapper().map(IOCType.IPV4, results):
            assert e.basis in ("observed", "reported", "contextual")
            assert e.evidence


# ---------------------------------------------------------------------------
# Deterministic AI fallback
# ---------------------------------------------------------------------------

def _fallback(results, value, ioc_type):
    risk = RiskScorer().score(results, ioc_value=value, ioc_type=ioc_type)
    ai = AIAnalyzer(enabled=False)
    return risk, ai.analyse(value, ioc_type, {}, risk)


class TestFallbackGuidance:

    def test_recommendations_are_actions_not_evidence_echo(self):
        risk, out = _fallback(case_b(), "185.220.101.1", IOCType.IPV4)
        reasons = set(risk.reasons)
        assert out.prioritized_recommendations
        assert not reasons & {r.action for r in out.prioritized_recommendations}
        assert not reasons & set(out.recommendations)
        # Key findings summarise; they do not duplicate the evidence list.
        assert not reasons & set(out.key_findings)
        assert out.why_malicious == risk.reasons

    def test_tor_context_and_partial_coverage_are_surfaced(self):
        _, out = _fallback(case_b(), "185.220.101.1", IOCType.IPV4)
        actions = " ".join(r.action for r in out.prioritized_recommendations)
        findings = " ".join(out.key_findings)
        assert "Tor" in actions
        assert "Shodan" in findings or "Shodan" in actions

    def test_weak_otx_only_evidence_is_not_called_malicious(self):
        _, out = _fallback(case_a(), "https://example.com/", IOCType.URL)
        assert out.why_malicious == []
        assert any(w.signal_type == "single_source" for w in out.weak_signals)

    def test_insufficient_data_is_not_presented_as_safe(self):
        _, out = _fallback({}, "security@example.com", IOCType.EMAIL)
        joined = " ".join(out.key_findings + [out.summary]).lower()
        assert "yetersiz veri" in joined
        assert "güvenli olduğu anlamına gelmez" in joined
        assert out.why_malicious == []
        assert out.requires_human_review is True
        for rec in out.prioritized_recommendations:
            assert "deterministic scoring" in rec.rationale.lower()


# ---------------------------------------------------------------------------
# Cache rehydration keeps the explanation consistent
# ---------------------------------------------------------------------------

class _DictCache:
    _enabled = True

    def __init__(self, payload=None):
        self.store = {} if payload is None else payload

    def get(self, key):
        return self.store.get(key)

    def set(self, key, value):
        self.store[key] = value


def test_cache_hit_rescores_from_cached_provider_data(monkeypatch):
    from ioc_enricher.enricher import IOCEnricher

    # Simulate an entry written by the previous scorer (35/MEDIUM, no
    # adjustments/floors persisted, C2 technique).
    legacy = EnrichmentResult(
        ioc="https://example.com/", ioc_type=IOCType.URL,
        provider_results=case_a(),
        risk_score=RiskScorer().score(case_a(), "https://example.com/", IOCType.URL),
    ).to_dict()
    legacy["risk_assessment"].update(score=35, level="MEDIUM")
    legacy["risk_assessment"].pop("score_adjustments", None)
    legacy["mitre_attack"] = [{
        "tactic": "Command and Control", "technique_id": "T1071",
        "technique_name": "Application Layer Protocol", "description": "C2",
    }]
    cache = _DictCache({"https://example.com/": legacy})

    enricher = IOCEnricher(cache=cache, ai_enabled=False)
    result = enricher.enrich("https://example.com/")

    assert result.from_cache is True
    assert result.risk_score.score == 15
    assert _reconciles(result.risk_score)
    assert result.mitre_mappings == []


# ---------------------------------------------------------------------------
# Markdown report reconciles too
# ---------------------------------------------------------------------------

def test_markdown_report_lists_adjustments_and_insufficient_data():
    from ioc_enricher.reports.generator import ReportGenerator

    zoom = _zoom_phishing()
    value = "https://zoom.web-interviews.live/download.php"
    risk = RiskScorer().score(zoom, ioc_value=value, ioc_type=IOCType.URL)
    md = ReportGenerator().to_markdown(EnrichmentResult(
        ioc=value, ioc_type=IOCType.URL, provider_results=zoom, risk_score=risk,
    ))
    for adj in risk.score_adjustments:
        assert f"{adj.points:+d} |" in md

    empty = RiskScorer().score({}, ioc_value="a@b.com", ioc_type=IOCType.EMAIL)
    md_empty = ReportGenerator().to_markdown(EnrichmentResult(
        ioc="a@b.com", ioc_type=IOCType.EMAIL, provider_results={}, risk_score=empty,
    ))
    # The report is written in English; so is its evidence note.
    assert "**Insufficient data:**" in md_empty


@pytest.mark.parametrize("cached_provider,expect_rebuilt", [("none", True), ("groq", False)])
def test_cache_hit_rebuilds_only_offline_narratives(cached_provider, expect_rebuilt):
    from ioc_enricher.enricher import IOCEnricher

    legacy = EnrichmentResult(
        ioc="185.220.101.1", ioc_type=IOCType.IPV4,
        provider_results=case_b(),
        risk_score=RiskScorer().score(case_b(), "185.220.101.1", IOCType.IPV4),
    ).to_dict()
    # Pre-change payload: no new risk keys, MITRE without basis/evidence,
    # narrative quoting the old reasons-as-recommendations behaviour.
    for key in ("score_adjustments", "evidence_status", "provider_coverage",
                "unavailable_providers"):
        legacy["risk_assessment"].pop(key)
    legacy["mitre_attack"] = [{
        "tactic": "Command and Control", "technique_id": "T1071",
        "technique_name": "Application Layer Protocol", "description": "C2",
    }]
    legacy["ai_analysis"] = {
        "summary": "OLD SUMMARY", "key_findings": ["VirusTotal: 13/92"],
        "recommendations": ["VirusTotal: 13/92"], "prioritized_recommendations": [],
        "provider": cached_provider,
    }
    enricher = IOCEnricher(cache=_DictCache({"185.220.101.1": legacy}), ai_enabled=False)
    result = enricher.enrich("185.220.101.1")

    assert result.risk_score.evidence_status == "partial"
    assert [m.technique_id for m in result.mitre_mappings] == ["T1090"]
    if expect_rebuilt:
        assert result.ai_analysis.summary != "OLD SUMMARY"
        assert "44/100" in result.ai_analysis.summary
        assert "VirusTotal: 13/92" not in result.ai_analysis.recommendations
    else:
        assert result.ai_analysis.summary == "OLD SUMMARY"
