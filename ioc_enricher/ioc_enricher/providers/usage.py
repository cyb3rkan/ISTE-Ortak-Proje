"""
Counting the requests really sent with a user's own provider keys.

``BaseProvider._request`` reports each request to its ``on_sent`` callback:
how many HTTP requests left (urllib3's own retries included) and, when the
answer says so, the state of the key's quota. A :class:`UsageMeter` collects
these for one enrichment (or a whole batch) and hands them over once; a
failure to store them is logged and never reaches the enrichment.
"""
from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass
from functools import partial
from typing import Callable, Dict, Mapping, Optional

from ..utils.logger import get_logger

log = get_logger(__name__)


@dataclass(frozen=True)
class QuotaReading:
    """What a provider itself says about a key's quota (None: not said)."""

    limit: Optional[int] = None
    used: Optional[int] = None
    remaining: Optional[int] = None
    resets_at: Optional[int] = None  # epoch seconds


#: ``(requests sent, quota reading or None)``
OnSent = Callable[[int, Optional[QuotaReading]], None]


class UsageMeter:
    """
    Thread-safe tally by provider id. :meth:`flush` stores it; what arrives
    later (a call that outlived the enrichment's deadline) is stored on its own.
    """

    def __init__(
        self, store: Callable[[Mapping[str, int], Mapping[str, QuotaReading]], None]
    ) -> None:
        self._store = store
        self._lock = threading.Lock()
        self._sent: Counter = Counter()
        self._readings: Dict[str, QuotaReading] = {}
        self._flushed = False

    def for_provider(self, provider_id: str) -> OnSent:
        return partial(self.record, provider_id)

    def record(self, provider_id: str, sent: int, reading: Optional[QuotaReading] = None) -> None:
        with self._lock:
            self._sent[provider_id] += sent
            if reading is not None:
                known = self._readings.get(provider_id)
                # Answers may arrive out of order: the lowest is the latest.
                if known is None or _lower(reading, known):
                    self._readings[provider_id] = reading
            late = self._flushed
        if late:
            self.flush()

    def flush(self) -> None:
        with self._lock:
            sent = {name: n for name, n in self._sent.items() if n > 0}
            readings, self._readings = self._readings, {}
            self._sent.clear()
            self._flushed = True
        if not sent and not readings:
            return
        try:
            self._store(sent, readings)
        except Exception as exc:  # noqa: BLE001 — counting never breaks an enrichment
            log.warning("Provider usage not recorded (%s).", type(exc).__name__)


def _lower(new: QuotaReading, old: QuotaReading) -> bool:
    if new.resets_at != old.resets_at:
        return (new.resets_at or 0) > (old.resets_at or 0)
    return old.remaining is None or (new.remaining is not None and new.remaining <= old.remaining)
