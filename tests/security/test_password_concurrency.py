"""
Argon2 work is capped process-wide.

Unauthenticated routes (login, register, reset-password) hash or verify on
every request and each Argon2 call takes ~64 MiB; without a cap a burst of
such requests runs one per threadpool worker at once and can exhaust memory.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from ioc_enricher.web.api.security import password as pw


class _SlowHasher:
    """Stands in for argon2's PasswordHasher and records peak concurrency."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = 0
        self.peak = 0

    def _work(self) -> None:
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        time.sleep(0.02)
        with self._lock:
            self.active -= 1

    def hash(self, password: str) -> str:
        self._work()
        return "$argon2id$fake"

    def verify(self, stored_hash: str, password: str) -> bool:
        self._work()
        return True


@pytest.fixture
def slow_hasher(monkeypatch: pytest.MonkeyPatch) -> _SlowHasher:
    fake = _SlowHasher()
    monkeypatch.setattr(pw, "_hasher", fake)
    return fake


def _burst(fn, calls: int) -> None:
    with ThreadPoolExecutor(max_workers=calls) as pool:
        list(pool.map(lambda _: fn(), range(calls)))


def test_concurrent_hashes_are_capped(slow_hasher: _SlowHasher) -> None:
    _burst(lambda: pw.hash_password("CorrectHorse1!"), pw.ARGON2_MAX_CONCURRENCY * 4)
    assert slow_hasher.peak <= pw.ARGON2_MAX_CONCURRENCY


def test_concurrent_verifies_are_capped(slow_hasher: _SlowHasher) -> None:
    _burst(
        lambda: pw.verify_password("CorrectHorse1!", "$argon2id$stored"),
        pw.ARGON2_MAX_CONCURRENCY * 4,
    )
    assert slow_hasher.peak <= pw.ARGON2_MAX_CONCURRENCY


def test_a_slot_is_released_when_argon2_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Boom:
        def verify(self, stored_hash: str, password: str) -> bool:
            raise RuntimeError("library failure")

    monkeypatch.setattr(pw, "_hasher", _Boom())
    for _ in range(pw.ARGON2_MAX_CONCURRENCY + 1):
        assert pw.verify_password("x", "$argon2id$stored") is False
    # Every slot came back: a full set can still be taken without blocking.
    taken = [pw._argon2_slots.acquire(timeout=1) for _ in range(pw.ARGON2_MAX_CONCURRENCY)]
    for ok in taken:
        if ok:
            pw._argon2_slots.release()
    assert all(taken)
