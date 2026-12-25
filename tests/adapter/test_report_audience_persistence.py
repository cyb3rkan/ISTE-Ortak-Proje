"""
Saved reports remember which view they were made for.

* A markdown report saved by a plain (``everyday``) account contains only the
  plain report — markdown cannot be filtered when it is read.
* Every saved report records its view in the served metadata, so the API can
  decide whether a reader may see it.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from ioc_enricher.web.report_store import ReportStore
from ioc_enricher.web.schemas import BatchEnrichRequest, EnrichRequest
from ioc_enricher.web.service import EnrichmentService

from .test_service import FakeEnricher


def _svc(tmp_path: Path) -> EnrichmentService:
    return EnrichmentService(enricher=FakeEnricher(), report_store=ReportStore(base_dir=tmp_path))


def _save(svc: EnrichmentService, fmt: str, audience):
    dto = svc.enrich_single(
        EnrichRequest(ioc="8.8.8.8", save_report_format=fmt), owner="user:1", audience=audience,
    )
    assert dto.report_id
    return svc.get_report(dto.report_id, owner="user:1")


def test_plain_markdown_for_everyday_accounts(tmp_path: Path) -> None:
    report = _save(_svc(tmp_path), "markdown", "everyday")
    assert report["metadata"]["audience"] == "everyday"
    content = report["content"]
    assert "8.8.8.8" in content
    assert "sade rapor" in content.lower()
    # Technical detail of the full markdown report stays out.
    assert "total_scans" not in content and "one vendor flagged" not in content


@pytest.mark.parametrize("audience", ["analyst", "admin"])
def test_technical_markdown_keeps_its_view(tmp_path: Path, audience: str) -> None:
    report = _save(_svc(tmp_path), "markdown", audience)
    assert report["metadata"]["audience"] == audience
    assert "sade rapor" not in report["content"].lower()


def test_json_report_records_its_view(tmp_path: Path) -> None:
    report = _save(_svc(tmp_path), "json", "everyday")
    assert report["metadata"]["audience"] == "everyday"


def test_reports_without_an_audience_are_marked_technical(tmp_path: Path) -> None:
    # Callers that predate views (CLI paths, old clients) produced the full report.
    report = _save(_svc(tmp_path), "markdown", None)
    assert report["metadata"]["audience"] == "analyst"


def test_batch_passes_the_audience_to_every_item(tmp_path: Path) -> None:
    svc = _svc(tmp_path)
    resp = svc.enrich_batch(
        BatchEnrichRequest(iocs=["8.8.8.8", "1.1.1.1"], save_report_format="markdown"),
        owner="user:1", audience="everyday",
    )
    for dto in resp.results:
        assert svc.get_report(dto.report_id, owner="user:1")["metadata"]["audience"] == "everyday"
