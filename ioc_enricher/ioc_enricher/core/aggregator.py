"""
Provider aggregator — queries all applicable providers concurrently.

The aggregator:
    1. Determines which providers support the requested IOC type.
    2. Dispatches queries to one bounded worker pool, shared by every
       enrichment of this aggregator: at most ``max_workers`` provider calls
       run at once, however many IOCs are in flight.
    3. Waits at most ``deadline_seconds`` per IOC. Providers that have not
       answered by then are reported as TIMEOUT, answers already in are
       kept, and calls still queued are cancelled. A call already running is
       bounded by the same deadline (see ``providers.base.call_deadline``).
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from typing import Collection, Dict, List, Optional, Tuple

from ..models import IOCType, ProviderResult, ProviderStatus
from ..providers.base import BaseProvider, call_deadline
from ..utils.logger import get_logger, ioc_ref
from ..utils.config import Config

log = get_logger(__name__)


# Mapping: IOCType → method name on BaseProvider
_METHOD_MAP: Dict[IOCType, str] = {
    IOCType.IPV4: "lookup_ip",
    IOCType.IPV6: "lookup_ip",
    IOCType.DOMAIN: "lookup_domain",
    IOCType.URL: "lookup_url",
    IOCType.MD5: "lookup_hash",
    IOCType.SHA1: "lookup_hash",
    IOCType.SHA256: "lookup_hash",
    IOCType.EMAIL: "lookup_email",
}


class ProviderAggregator:
    """
    Concurrent provider query dispatcher.

    Args:
        providers:        List of initialised provider instances.
        max_workers:      Size of the shared worker pool (default from Config).
        deadline_seconds: Time budget per IOC (default from Config; 0 = none).
    """

    def __init__(
        self,
        providers: List[BaseProvider],
        max_workers: Optional[int] = None,
        deadline_seconds: Optional[float] = None,
    ) -> None:
        self._providers = providers
        self._max_workers = max_workers or Config.MAX_CONCURRENT_REQUESTS
        deadline = Config.IOC_DEADLINE_SECONDS if deadline_seconds is None else deadline_seconds
        self._deadline: Optional[float] = deadline if deadline and deadline > 0 else None
        self._pool: Optional[ThreadPoolExecutor] = None
        self._pool_lock = threading.Lock()

    def _executor(self) -> ThreadPoolExecutor:
        with self._pool_lock:
            if self._pool is None:
                self._pool = ThreadPoolExecutor(
                    max_workers=self._max_workers, thread_name_prefix="ioc-provider"
                )
            return self._pool

    def close(self, wait: bool = False) -> None:
        """Shut the worker pool down; calls not started yet are cancelled."""
        with self._pool_lock:
            pool, self._pool = self._pool, None
        if pool is not None:
            pool.shutdown(wait=wait, cancel_futures=True)

    def slot_state(self, name: str) -> Optional[Tuple[float, bool]]:
        """
        ``(seconds until provider *name* may be asked, daily quota used up)``;
        ``None`` when this aggregator has no such provider.
        """
        for provider in self._providers:
            if provider.name == name:
                state = getattr(provider, "slot_state", None)
                return state() if callable(state) else (0.0, False)
        return None

    @staticmethod
    def _call(
        provider: BaseProvider, method_name: str, ioc_value: str, deadline: Optional[float]
    ) -> ProviderResult:
        with call_deadline(deadline):
            return getattr(provider, method_name)(ioc_value)

    def query(
        self, ioc_value: str, ioc_type: IOCType, only: Optional[Collection[str]] = None
    ) -> Dict[str, ProviderResult]:
        """
        Query all compatible providers concurrently.

        Args:
            ioc_value: The indicator string.
            ioc_type:  Validated IOC type.
            only:      Names of the providers to ask (default: all).

        Returns:
            Dict mapping provider name → ProviderResult.
        """
        method_name = _METHOD_MAP.get(ioc_type)
        if not method_name:
            log.warning("No provider method for IOC type: %s", ioc_type.value)
            return {}

        # Filter providers that declare support for this IOC type
        eligible = [p for p in self._providers if p.supports(ioc_type)
                    and (only is None or p.name in only)]

        if not eligible:
            log.warning("No providers available for %s.", ioc_ref(ioc_value, ioc_type))
            return {}

        log.info(
            "Querying %d provider(s) for %s",
            len(eligible),
            ioc_ref(ioc_value, ioc_type),
        )

        deadline = None if self._deadline is None else time.monotonic() + self._deadline
        pool = self._executor()
        futures = {
            pool.submit(self._call, provider, method_name, ioc_value, deadline): provider
            for provider in eligible
        }
        results: Dict[str, ProviderResult] = {}

        try:
            for future in as_completed(
                futures, timeout=None if deadline is None else max(0.0, deadline - time.monotonic())
            ):
                provider = futures[future]
                try:
                    result: ProviderResult = future.result()
                    results[provider.name] = result
                    log.info(
                        "Provider %s → %s (%.2fs)",
                        provider.name,
                        result.status.value,
                        result.response_time,
                    )
                except Exception as exc:  # noqa: BLE001
                    log.error(
                        "Unhandled exception from provider %s (%s).",
                        provider.name,
                        type(exc).__name__,
                    )
                    results[provider.name] = ProviderResult(
                        provider=provider.name,
                        status=ProviderStatus.ERROR,
                        error="Unexpected provider error.",
                    )
        except FuturesTimeout:
            late = []
            for future, provider in futures.items():
                if provider.name in results:
                    continue
                queued = future.cancel()  # a call still queued never starts
                late.append(provider.name)
                results[provider.name] = ProviderResult(
                    provider=provider.name,
                    status=ProviderStatus.TIMEOUT,
                    error=f"No answer within the {self._deadline:g}s enrichment deadline.",
                    failure="not_sent" if queued else "temporary",
                )
            log.warning(
                "Enrichment deadline (%gs) reached; no answer from: %s",
                self._deadline,
                ", ".join(late),
            )

        return results
