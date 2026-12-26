"""One lock per key, kept only while somebody holds or waits for it."""
from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Dict, Iterator, List, Optional


class KeyedLocks:
    """Serialises work on the same key; different keys never wait for each other."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        # key -> [lock, number of holders and waiters]
        self._locks: Dict[str, List] = {}

    @contextmanager
    def hold(
        self, key: str, *, timeout: Optional[float] = None, max_waiters: Optional[int] = None
    ) -> Iterator[bool]:
        """
        Hold the lock of *key* inside the block and yield True; yield False,
        without the lock, when it is not free within *timeout* seconds
        (``None``: wait as long as it takes) or *max_waiters* already wait.
        """
        with self._guard:
            entry = self._locks.setdefault(key, [threading.Lock(), 0])
            queue_full = max_waiters is not None and entry[1] > max_waiters
            entry[1] += 1
        held = False
        try:
            if not queue_full:
                held = entry[0].acquire(timeout=-1 if timeout is None else max(0.0, timeout))
            yield held
        finally:
            if held:
                entry[0].release()
            with self._guard:
                entry[1] -= 1
                if entry[1] == 0:
                    self._locks.pop(key, None)

    def users(self, key: str) -> int:
        """How many hold or wait for *key* right now."""
        with self._guard:
            entry = self._locks.get(key)
            return entry[1] if entry else 0

    def __len__(self) -> int:
        with self._guard:
            return len(self._locks)
