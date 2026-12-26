"""
One account must not use up what all accounts share: the report directory, and
the worker threads that wait for a cache entry another request is completing.
"""
from __future__ import annotations

import os
import threading
import time
from types import SimpleNamespace

import pytest

import ioc_enricher.enricher as enricher_mod
from ioc_enricher.enricher import EntryBusyError, IOCEnricher
from ioc_enricher.utils.cache import Cache
from ioc_enricher.utils.keyed_lock import KeyedLocks
from ioc_enricher.web.report_store import ReportStore

from .test_cached_ioc_quota import _BATCH, _ENRICH, _VT, _Cfg, build  # noqa: F401 (fixture)

_KB300 = {"blob": "x" * 300_000}


def _save(store, tmp_path, owner, age, fmt="json"):
    content = _KB300 if fmt == "json" else "x" * 300_000
    rid = store.save_report(content, fmt, metadata={"owner": owner} if owner else None)
    path = tmp_path / f"{rid}{'.json' if fmt == 'json' else '.md'}"
    os.utime(path, (time.time() - age,) * 2)
    return path


# --- reports --------------------------------------------------------------

@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_a_flood_of_reports_only_evicts_its_owners(tmp_path, fmt):
    store = ReportStore(base_dir=tmp_path, max_total_mb=1)
    victim = _save(store, tmp_path, "ayse", age=5000, fmt=fmt)          # the oldest of all
    flood = [_save(store, tmp_path, "mallory", age=1000 - i, fmt=fmt) for i in range(6)]
    store.prune()
    assert victim.exists()
    assert [p.exists() for p in flood] == [False] * 4 + [True] * 2      # their oldest first


def test_owner_like_content_cannot_shift_the_blame(tmp_path):
    store = ReportStore(base_dir=tmp_path, max_total_mb=1)
    victim = _save(store, tmp_path, "ayse", age=5000)
    for i in range(6):
        rid = store.save_report({"metadata": {"owner": "ayse"}, **_KB300}, "json",
                                metadata={"owner": "mallory"})
        os.utime(tmp_path / f"{rid}.json", (time.time() - 1000 + i,) * 2)
    store.prune()
    assert victim.exists()


def test_reports_without_an_owner_or_damaged_still_count(tmp_path):
    store = ReportStore(base_dir=tmp_path, max_total_mb=1)
    for i in range(3):
        _save(store, tmp_path, None, age=1000 - i)
    damaged = _save(store, tmp_path, "x", age=900)
    damaged.write_text("{" + "x" * 300_000, encoding="utf-8")
    store.prune()
    assert sum(p.stat().st_size for p in tmp_path.iterdir()) <= 1024 * 1024


def test_a_burst_is_pruned_before_the_hourly_run(tmp_path):
    store = ReportStore(base_dir=tmp_path, max_total_mb=1)
    for _ in range(20):
        store.save_report(_KB300, "json", metadata={"owner": "mallory"})
    assert sum(p.stat().st_size for p in tmp_path.iterdir()) <= 2 * 1024 * 1024


# --- waiting for an entry -------------------------------------------------

def test_the_lock_gives_up_in_time_and_limits_its_queue():
    locks = KeyedLocks()
    with locks.hold("k") as first:
        assert first
        out = []

        def wait(timeout):
            with locks.hold("k", timeout=timeout, max_waiters=1) as held:
                out.append(held)

        waiter = threading.Thread(target=wait, args=(0.5,))
        waiter.start()
        while locks.users("k") < 2:
            time.sleep(0.005)
        begun = time.monotonic()
        wait(5)                                   # queue full: refused at once
        assert out == [False] and time.monotonic() - begun < 0.3
        waiter.join(5)
        assert out == [False, False]
        with locks.hold("other", timeout=0) as held:
            assert held
    assert len(locks) == 0
    with locks.hold("k", timeout=0) as held:
        assert held


@pytest.fixture()
def busy(tmp_path, monkeypatch):
    """An enricher whose entry for 45.33.32.1 is held by another request."""
    monkeypatch.setattr(enricher_mod, "VirusTotalProvider", _VT)
    _VT.limited, _VT.calls = set(), []
    enricher = IOCEnricher(config=_Cfg, ai_enabled=False,
                           cache=Cache(cache_dir=tmp_path / "c", enabled=True))
    enricher.ENTRY_WAIT_SECONDS = 0.05
    return SimpleNamespace(enricher=enricher, ip="45.33.32.1")


@pytest.mark.parametrize("refresh", [False, True])
def test_a_busy_entry_is_served_as_stored(busy, refresh):
    _VT.limited = {busy.ip}
    busy.enricher.enrich(busy.ip)
    with busy.enricher._entry_locks.hold(busy.ip):
        result = busy.enricher.enrich(busy.ip, refresh=refresh)
    assert result.from_cache and result.completion.state == "pending"
    assert len(_VT.calls) == 1                    # nobody was asked


def test_a_busy_entry_without_a_result_says_so(busy):
    with busy.enricher._entry_locks.hold(busy.ip):
        with pytest.raises(EntryBusyError):
            busy.enricher.enrich(busy.ip)
    assert _VT.calls == []


def test_busy_answers_ask_to_retry_and_cost_nothing(build):  # noqa: F811
    client = build(per_minute=2)
    enricher = client.enricher
    enricher.ENTRY_WAIT_SECONDS = 0.05
    namespaces = []
    real = enricher._entry_locks.hold

    class Busy:
        def hold(self, key, **kwargs):
            namespaces.append(key)
            if key.endswith("45.33.32.1"):
                from contextlib import nullcontext
                return nullcontext(False)
            return real(key, **kwargs)

    enricher._entry_locks = Busy()
    single = client.post(_ENRICH, json={"ioc": "45.33.32.1"})
    assert single.status_code == 429
    assert single.headers["retry-after"] == "5"
    problem = single.json()
    assert problem["type"] == "https://errors.ioc-enricher.local/lookup-busy"
    assert problem["retry_after_seconds"] == 5
    assert problem["detail"] == "Bu IOC başka bir istekte sorgulanıyor; birazdan tekrar deneyin."
    batch = client.post(_BATCH, json={"iocs": ["45.33.32.1", "45.33.32.2"]}).json()
    assert [e["error_type"] for e in batch["errors"]] == ["busy"]
    assert [r["ioc"] for r in batch["results"]] == ["45.33.32.2"]
    # Two units a minute: only 45.33.32.2 was charged for good.
    assert client.post(_ENRICH, json={"ioc": "45.33.32.3"}).status_code == 200
    limited = client.post(_ENRICH, json={"ioc": "45.33.32.4"})
    assert limited.status_code == 429
    # A real limit keeps its own type.
    assert limited.json()["type"] == "https://errors.ioc-enricher.local/rate-limit"
