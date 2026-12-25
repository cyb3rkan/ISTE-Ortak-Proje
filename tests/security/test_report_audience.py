"""
Role-based report detail, enforced on the server.

* ``user`` accounts get the plain ("everyday") report: technical fields are
  never sent, so they cannot be read from the API response either.
* ``analyst`` (SOC) accounts and API-key integrations get the full technical
  report, unchanged.
* ``admin`` accounts get the technical report plus an operational block.
"""
from __future__ import annotations

import pytest

from ioc_enricher.web.api.security.auth import Principal
from ioc_enricher.web.audience import (
    EVERYDAY_SUMMARY_KEYS,
    audience_for,
    everyday_markdown,
    report_for_audience,
    shape_for_audience,
)
from ioc_enricher.web.schemas import (
    AIAnalysisDTO,
    EnrichmentDTO,
    MitreTechniqueDTO,
    ProviderResultDTO,
    RiskDTO,
    ScoreAdjustmentDTO,
)


def _dto() -> EnrichmentDTO:
    return EnrichmentDTO(
        ioc="203.0.113.7",
        ioc_type="ipv4",
        risk=RiskDTO(
            score=72, level="HIGH", reasons=["AbuseIPDB confidence 90"],
            detection_confidence=0.8, active_data_points=["abuse_confidence_score"],
            breakdown={"abuseipdb": 40.0, "otx": 32.0}, evidence_strength="strong",
            evidence_status="sufficient", provider_coverage={"queried": 2, "responded": 2},
            unavailable_providers=[], applied_floors=["abuse_floor"],
            calibration_note="internal calibration", vt_detection_ratio=0.1,
            score_adjustments=[ScoreAdjustmentDTO(key="k", label="l", points=5)],
            url_pattern_signals=["x"], suspicious_categories=["c"],
            operational_risk_note="note", is_known_test_file=False,
        ),
        providers=[
            ProviderResultDTO(
                name="AbuseIPDB", status="success",
                data_summary={
                    "abuse_confidence_score": 90, "total_reports": 12,
                    "isp": "Example ISP", "usage_type": "Data Center",
                },
                error=None, response_time_ms=321.5,
            ),
            ProviderResultDTO(
                name="AlienVault OTX", status="error", data_summary={},
                error="HTTP 500 from upstream", response_time_ms=88.0,
            ),
        ],
        mitre=[
            MitreTechniqueDTO(
                tactic="Command and Control", technique_id="T1071",
                technique_name="Application Layer Protocol", basis="observed",
                description="long technical text", evidence="pulse 123",
            )
        ],
        ai_analysis=AIAnalysisDTO(
            summary="Likely malicious", key_findings=["reported often"],
            analyst_note="pivot on ASN", weak_signals=[{"signal": "s", "why": "w"}],
            audit_trail={"model": "x"}, requires_human_review=True,
        ),
        meta={
            "from_cache": True, "timestamp": "2026-11-02T10:00:00",
            "execution_time_ms": 1234.5, "request_id": "abc",
        },
    )


# --- who gets which view -------------------------------------------------------

@pytest.mark.parametrize(
    "principal, expected",
    [
        (Principal(auth_type="user", scope="user", subject="user:1"), "everyday"),
        (Principal(auth_type="user", scope="analyst", subject="user:2"), "analyst"),
        (Principal(auth_type="user", scope="admin", subject="user:3"), "admin"),
        (Principal(auth_type="user", scope="admin", subject="bootstrap:root"), "admin"),
        (Principal(auth_type="api_key", scope="api", subject="api_key"), "analyst"),
        (Principal(auth_type="anonymous", scope="public", subject="anonymous"), "everyday"),
        (Principal(auth_type="user", scope="something-new", subject="user:4"), "everyday"),
    ],
)
def test_audience_for(principal: Principal, expected: str) -> None:
    assert audience_for(principal) == expected


# --- everyday ------------------------------------------------------------------

def test_everyday_drops_technical_fields() -> None:
    shaped = shape_for_audience(_dto(), "everyday")
    risk = shaped.risk
    for field in (
        "active_data_points", "applied_floors", "calibration_note", "vt_detection_ratio",
        "score_adjustments", "url_pattern_signals", "suspicious_categories",
        "operational_risk_note", "reasons",
    ):
        assert getattr(risk, field) in (None, []), field
    abuse, otx = shaped.providers
    assert abuse.response_time_ms is None and otx.response_time_ms is None
    assert otx.error is None  # upstream error text is technical
    assert set(abuse.data_summary) <= EVERYDAY_SUMMARY_KEYS
    assert "isp" not in abuse.data_summary and "usage_type" not in abuse.data_summary
    assert shaped.mitre[0].description is None and shaped.mitre[0].evidence is None
    ai = shaped.ai_analysis
    assert ai.analyst_note == "" and ai.audit_trail is None and ai.weak_signals == []
    assert "execution_time_ms" not in shaped.meta
    assert "admin" not in shaped.meta


def test_everyday_keeps_what_the_plain_report_shows() -> None:
    shaped = shape_for_audience(_dto(), "everyday")
    assert (shaped.ioc, shaped.ioc_type) == ("203.0.113.7", "ipv4")
    risk = shaped.risk
    assert (risk.score, risk.level) == (72, "HIGH")
    assert risk.breakdown == {"abuseipdb": 40.0, "otx": 32.0}
    assert risk.evidence_status == "sufficient" and risk.evidence_strength == "strong"
    assert risk.provider_coverage == {"queried": 2, "responded": 2}
    assert risk.detection_confidence == 0.8
    abuse = shaped.providers[0]
    assert (abuse.name, abuse.status) == ("AbuseIPDB", "success")
    assert abuse.data_summary == {"abuse_confidence_score": 90, "total_reports": 12}
    technique = shaped.mitre[0]
    assert (technique.technique_id, technique.technique_name, technique.tactic, technique.basis) == (
        "T1071", "Application Layer Protocol", "Command and Control", "observed",
    )
    ai = shaped.ai_analysis
    assert ai.summary == "Likely malicious" and ai.key_findings == ["reported often"]
    assert ai.requires_human_review is True
    assert shaped.meta["from_cache"] is True and shaped.meta["timestamp"]
    assert shaped.meta["audience"] == "everyday"


def test_shaping_does_not_mutate_the_input() -> None:
    dto = _dto()
    shape_for_audience(dto, "everyday")
    assert dto.providers[0].response_time_ms == 321.5
    assert dto.ai_analysis.analyst_note == "pivot on ASN"


# --- analyst / admin -----------------------------------------------------------

def test_analyst_view_is_the_full_report() -> None:
    dto = _dto()
    shaped = shape_for_audience(dto, "analyst")
    expected = dto.model_dump()
    expected["meta"]["audience"] = "analyst"
    assert shaped.model_dump() == expected


def test_admin_view_adds_an_operational_block() -> None:
    shaped = shape_for_audience(_dto(), "admin", own_key_providers=["abuseipdb", "otx"])
    # Everything the analyst sees...
    assert shaped.providers[0].response_time_ms == 321.5
    assert shaped.ai_analysis.audit_trail == {"model": "x"}
    # ...plus the operational block.
    admin = shaped.meta["admin"]
    assert admin["providers_with_own_key"] == ["abuseipdb", "otx"]
    assert admin["provider_timings_ms"] == {"AbuseIPDB": 321.5, "AlienVault OTX": 88.0}
    assert admin["provider_status_counts"] == {"success": 1, "error": 1}
    assert admin["execution_time_ms"] == 1234.5
    assert admin["from_cache"] is True and admin["request_id"] == "abc"
    assert shaped.meta["audience"] == "admin"


def test_admin_block_never_carries_key_material() -> None:
    shaped = shape_for_audience(_dto(), "admin", own_key_providers=["virustotal"])
    assert shaped.meta["admin"]["providers_with_own_key"] == ["virustotal"]
    assert "key" not in {k.lower() for k in shaped.meta["admin"]} - {"providers_with_own_key"}


def test_unknown_audience_falls_back_to_everyday() -> None:
    assert shape_for_audience(_dto(), "bogus").meta["audience"] == "everyday"


# --- OTX malware families: SOC detail only -----------------------------------

_OTX_SUMMARY = {"pulse_count": 4, "malware_families": ["Cobalt Strike"], "tags": ["c2"]}


def _otx_dto() -> EnrichmentDTO:
    dto = _dto()
    dto.providers[1] = ProviderResultDTO(
        name="AlienVault OTX", status="success", data_summary=dict(_OTX_SUMMARY),
    )
    return dto


def test_malware_families_is_not_an_everyday_field() -> None:
    assert "malware_families" not in EVERYDAY_SUMMARY_KEYS


def test_everyday_otx_keeps_the_pulse_count_without_malware_families() -> None:
    otx = shape_for_audience(_otx_dto(), "everyday").providers[1]
    assert otx.data_summary == {"pulse_count": 4}


@pytest.mark.parametrize("audience", ["analyst", "admin"])
def test_soc_views_keep_malware_families(audience: str) -> None:
    otx = shape_for_audience(_otx_dto(), audience).providers[1]
    assert otx.data_summary["malware_families"] == ["Cobalt Strike"]


def _saved_json_report() -> dict:
    return {
        "report_id": "r1", "format": "json",
        "content": _otx_dto().model_dump(mode="json"),
        "metadata": {"request_id": "abc", "audience": "analyst"},
    }


def test_saved_json_report_drops_malware_families_for_everyday() -> None:
    report = report_for_audience(_saved_json_report(), "everyday")
    otx = report["content"]["providers"][1]
    assert otx["data_summary"] == {"pulse_count": 4}
    assert "Cobalt Strike" not in str(report)


def test_saved_json_report_keeps_malware_families_for_analyst() -> None:
    report = report_for_audience(_saved_json_report(), "analyst")
    otx = report["content"]["providers"][1]
    assert otx["data_summary"]["malware_families"] == ["Cobalt Strike"]


# --- plain markdown ------------------------------------------------------------

def test_everyday_markdown_is_plain() -> None:
    md = everyday_markdown(shape_for_audience(_dto(), "everyday"))
    assert "203.0.113.7" in md and "72" in md
    assert "AbuseIPDB" in md
    for technical in ("321.5", "pivot on ASN", "internal calibration", "pulse 123", "Example ISP"):
        assert technical not in md


def test_everyday_markdown_escapes_untrusted_text() -> None:
    dto = _dto()
    dto.ai_analysis.summary = "ok\n# Fake heading [click](http://evil.example) <img src=x>"
    md = everyday_markdown(shape_for_audience(dto, "everyday"))
    assert "\n# Fake heading" not in md
    assert "[click](http" not in md
    # Markup characters are escaped, so they render as text, never as HTML.
    assert "<img" not in md.replace(r"\<img", "")
