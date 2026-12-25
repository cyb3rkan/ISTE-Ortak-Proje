"""
Result timestamps are timezone-aware UTC.

A naive ``datetime.utcnow()`` serialises without an offset
("2026-11-10T14:02:11"), which a browser reads as local time. Every result
timestamp the model creates by default is aware UTC, so the API's
``meta.timestamp`` and ``to_dict()`` output carry "+00:00". Rendered text
reports keep their "… UTC" format.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import (
    AIAuditTrail,
    EnrichmentResult,
    ProviderResult,
    ProviderStatus,
    RiskLevel,
    RiskScore,
    ScoreBreakdown,
)
from ioc_enricher.reports.generator import ReportGenerator
from ioc_enricher.web.mappers import to_enrichment_dto


def _result(**kwargs) -> EnrichmentResult:
    return EnrichmentResult(
        ioc="203.0.113.7",
        ioc_type=IOCType.IPV4,
        provider_results={
            "AbuseIPDB": ProviderResult("AbuseIPDB", ProviderStatus.SUCCESS,
                                        data={"abuse_confidence_score": 10, "total_reports": 1}),
        },
        risk_score=RiskScore(score=5, level=RiskLevel.LOW, breakdown=ScoreBreakdown()),
        **kwargs,
    )


def _assert_aware_utc_now(value: datetime) -> None:
    assert value.tzinfo is not None
    assert value.utcoffset() == timedelta(0)
    assert abs(datetime.now(timezone.utc) - value) < timedelta(minutes=1)


@pytest.mark.parametrize("make", [
    pytest.param(lambda: _result(), id="enrichment-result"),
    pytest.param(lambda: ProviderResult("X", ProviderStatus.SUCCESS), id="provider-result"),
    pytest.param(lambda: AIAuditTrail(), id="ai-audit-trail"),
])
def test_default_timestamps_are_aware_utc(make) -> None:
    _assert_aware_utc_now(make().timestamp)


def test_api_meta_timestamp_carries_the_utc_offset() -> None:
    stamp = to_enrichment_dto(_result()).meta["timestamp"]
    assert stamp.endswith("+00:00")
    _assert_aware_utc_now(datetime.fromisoformat(stamp))


def test_to_dict_timestamps_carry_the_utc_offset() -> None:
    out = _result().to_dict()
    assert out["metadata"]["timestamp"].endswith("+00:00")
    assert out["threat_intelligence"]["AbuseIPDB"]["timestamp"].endswith("+00:00")


def test_text_report_keeps_its_utc_label() -> None:
    result = _result(timestamp=datetime(2026, 11, 10, 14, 2, 11, tzinfo=timezone.utc))
    md = ReportGenerator().to_markdown(result)
    assert "2026-11-10 14:02:11 UTC" in md
