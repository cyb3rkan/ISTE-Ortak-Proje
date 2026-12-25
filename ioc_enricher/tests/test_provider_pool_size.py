"""
The shared provider worker pool must not be the bottleneck of a few
concurrent enrichments.

Every enrichment of one IOCEnricher shares one pool of
``MAX_CONCURRENT_REQUESTS`` workers, and the per-IOC deadline runs while a
call waits in its queue. With the old default (5) a single IOC on all six
providers already queued, and three or four concurrent requests turned queue
time into spurious "timeout" results.
"""
from __future__ import annotations

from ioc_enricher import enricher as enricher_mod
from ioc_enricher.utils import config as config_mod

_CONCURRENT_IOCS_WITHOUT_QUEUEING = 4


def test_default_pool_runs_several_iocs_on_every_provider_at_once() -> None:
    providers = len(enricher_mod._PROVIDER_IDS)
    assert (
        config_mod.DEFAULT_MAX_CONCURRENT_REQUESTS
        >= _CONCURRENT_IOCS_WITHOUT_QUEUEING * providers
    )


def test_default_stays_within_the_configurable_bound() -> None:
    assert 1 <= config_mod.DEFAULT_MAX_CONCURRENT_REQUESTS <= 64
