"""
Batch items run with bounded concurrency.

Items used to run strictly one after another, so a batch of slow IOCs spent
its whole time budget on the first few and reported the rest as
``deadline_exceeded``.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from ioc_enricher.web.report_store import ReportStore
from ioc_enricher.web.schemas import BatchEnrichRequest
from ioc_enricher.web.service import EnrichmentService

from .test_service import FakeEnricher

_IOCS = [f"10.0.0.{i}" for i in range(1, 10)]


class _ConcurrencyProbe(FakeEnricher):
    """Each enrich() takes real time and records the peak parallelism."""

    def __init__(self, seconds: float = 0.05, raise_on=None) -> None:
        super().__init__(raise_on=raise_on)
        self._seconds = seconds
        self._lock = threading.Lock()
        self.active = 0
        self.peak = 0

    def enrich(self, raw_ioc, save_report=None, use_cache=True):
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(self._seconds)
            return super().enrich(raw_ioc, save_report=save_report, use_cache=use_cache)
        finally:
            with self._lock:
                self.active -= 1


def _svc(tmp_path: Path, enricher, **kwargs) -> EnrichmentService:
    return EnrichmentService(
        enricher=enricher, report_store=ReportStore(base_dir=tmp_path), **kwargs
    )


def test_items_run_concurrently_up_to_the_limit(tmp_path: Path) -> None:
    probe = _ConcurrencyProbe()
    resp = _svc(tmp_path, probe, batch_concurrency=3).enrich_batch(
        BatchEnrichRequest(iocs=_IOCS)
    )
    assert probe.peak == 3
    assert resp.summary["success"] == len(_IOCS)


def test_result_and_error_order_follow_the_request(tmp_path: Path) -> None:
    probe = _ConcurrencyProbe(raise_on={"10.0.0.2": ValueError("bad"), "10.0.0.7": ValueError("bad")})
    resp = _svc(tmp_path, probe, batch_concurrency=4).enrich_batch(
        BatchEnrichRequest(iocs=_IOCS)
    )
    assert [r.ioc for r in resp.results] == [i for i in _IOCS if i not in {"10.0.0.2", "10.0.0.7"}]
    assert [e["ioc"] for e in resp.errors] == ["10.0.0.2", "10.0.0.7"]
    assert resp.summary["success"] + resp.summary["failed"] == resp.summary["unique"]


def test_default_constructor_stays_sequential(tmp_path: Path) -> None:
    probe = _ConcurrencyProbe(seconds=0.01)
    _svc(tmp_path, probe).enrich_batch(BatchEnrichRequest(iocs=_IOCS[:4]))
    assert probe.peak == 1


@pytest.mark.parametrize("bad", [0, -2])
def test_non_positive_concurrency_means_sequential(tmp_path: Path, bad: int) -> None:
    probe = _ConcurrencyProbe(seconds=0.01)
    _svc(tmp_path, probe, batch_concurrency=bad).enrich_batch(
        BatchEnrichRequest(iocs=_IOCS[:3])
    )
    assert probe.peak == 1


def test_settings_default_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    from ioc_enricher.web.settings import load_settings

    monkeypatch.delenv("IOC_WEB_BATCH_CONCURRENCY", raising=False)
    assert load_settings().batch_concurrency == 3
    monkeypatch.setenv("IOC_WEB_BATCH_CONCURRENCY", "5")
    assert load_settings().batch_concurrency == 5


def test_default_service_uses_configured_concurrency(monkeypatch: pytest.MonkeyPatch) -> None:
    from ioc_enricher.web.api import deps

    monkeypatch.setenv("IOC_WEB_BATCH_CONCURRENCY", "2")
    monkeypatch.setattr(deps, "_default_enricher", lambda: FakeEnricher())
    deps._default_service.cache_clear()
    deps._default_settings.cache_clear()
    try:
        assert deps.get_enrichment_service()._batch_concurrency == 2
    finally:
        deps._default_service.cache_clear()
        deps._default_settings.cache_clear()
