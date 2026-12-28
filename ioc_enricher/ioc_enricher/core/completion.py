"""
Which provider answers of a result are still missing, and when to ask again.

A provider that was rate limited, timed out or failed temporarily is *pending*:
the same request, sent again later, asks only that provider. After
:data:`MAX_ATTEMPTS` temporary failures, or on a permanent error (rejected key,
bad request), it is *failed* and never asked again for this cached result. So
is one whose *monthly* quota may be used up: waiting would not bring it back.
Requests held back by a rate limit are not attempts.
"""
from __future__ import annotations

import math
from datetime import datetime
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from ..models.result import Completion, ProviderCompletion, ProviderResult, ProviderStatus

#: Temporary failures of one provider for one IOC before it is given up.
MAX_ATTEMPTS = 3
#: Shortest time between two attempts after a temporary failure.
TEMPORARY_RETRY_SECONDS = 60.0

PENDING = "pending"
FAILED = "failed"

#: ``name -> (seconds until a request may be sent, daily quota used up)``, or
#: ``None`` when the provider is not available to this caller (any more).
SlotState = Callable[[str], Optional[Tuple[float, bool]]]

_ANSWERED = (ProviderStatus.SUCCESS, ProviderStatus.NOT_FOUND)


def is_answer(result: ProviderResult) -> bool:
    """The provider looked the IOC up (with or without a record)."""
    return result.status in _ANSWERED


def missing_state(result: ProviderResult) -> Optional[Tuple[str, str]]:
    """``(state, reason)`` of a missing answer, or ``None`` when none is missing."""
    if is_answer(result) or result.status == ProviderStatus.UNSUPPORTED:
        return None
    if result.status == ProviderStatus.RATE_LIMITED:
        if result.failure == "monthly_quota":
            return FAILED, "monthly_quota"
        return PENDING, "minute_limit"
    temporary = result.failure in ("temporary", "not_sent") or (
        result.status == ProviderStatus.TIMEOUT and result.failure is None
    )
    if temporary:
        if result.attempts >= MAX_ATTEMPTS:
            return FAILED, "attempts_exhausted"
        return PENDING, "temporary_error"
    # Entries cached before failures were classified only have the message.
    if result.failure == "key_rejected" or (result.error or "").startswith(("HTTP 401", "HTTP 403")):
        return FAILED, "key_rejected"
    return FAILED, "provider_error"


def count_attempt(result: ProviderResult, previous: Optional[ProviderResult] = None) -> None:
    """Carry the failure count of *previous* over to a new *result*."""
    before = previous.attempts if previous is not None else 0
    result.attempts = 0 if is_answer(result) else before + (result.failure == "temporary")


def _wait(result: ProviderResult, slot_wait: float, now: datetime) -> float:
    if result.status != ProviderStatus.RATE_LIMITED:
        age = (now - result.timestamp).total_seconds()
        return max(slot_wait, min(TEMPORARY_RETRY_SECONDS, TEMPORARY_RETRY_SECONDS - age), 0.0)
    return max(slot_wait, 0.0)


def due_providers(
    results: Mapping[str, ProviderResult], slot_state: SlotState, now: datetime, max_wait: float
) -> List[str]:
    """Pending providers worth asking now (the limiter may sleep *max_wait*)."""
    due = []
    for name, result in results.items():
        state = missing_state(result)
        slot = slot_state(name) if state is not None and state[0] == PENDING else None
        if slot is None:
            continue
        cooling_down = _wait(result, 0.0, now) > 0
        if not cooling_down and slot[0] <= max_wait:
            due.append(name)
    return due


def describe(
    results: Mapping[str, ProviderResult], slot_state: SlotState, now: datetime, *, cacheable: bool
) -> Optional[Completion]:
    """The completion state of a result, or ``None`` when nothing is missing."""
    items: List[ProviderCompletion] = []
    for name, result in results.items():
        missing = missing_state(result)
        if missing is None:
            continue
        state, reason = missing
        retry_after: Optional[int] = None
        if state == PENDING:
            slot = slot_state(name)
            if slot is None:
                state, reason = FAILED, "provider_error"
            else:
                if slot[1]:
                    reason = "daily_quota"
                if cacheable:
                    retry_after = math.ceil(_wait(result, slot[0], now))
        items.append(ProviderCompletion(
            name=name, state=state, reason=reason, retry_after_seconds=retry_after,
            attempts=result.attempts, max_attempts=MAX_ATTEMPTS,
        ))
    if not items:
        return None
    waits = [i.retry_after_seconds for i in items if i.retry_after_seconds is not None]
    pending = any(i.state == PENDING for i in items)
    return Completion(
        state=PENDING if pending else FAILED,
        retryable=pending and cacheable,
        retry_after_seconds=min(waits) if waits else None,
        providers=items,
    )


def is_waiting(completion: Optional[Completion]) -> bool:
    """
    More data is expected soon, so an AI narrative would be written too early.
    Not when only the daily quota is awaited, or nothing can be completed.
    """
    return completion is not None and completion.retryable and any(
        p.state == PENDING and p.reason != "daily_quota" for p in completion.providers
    )


def summarise(
    completions: List[Optional[Completion]], batch_size: int, next_slot_wait: float
) -> Dict[str, Optional[int]]:
    """
    ``summary.completion`` of a batch: what is missing in *this* response and
    how to pace the next request. The pace is always given, since the client's
    list may hold pending IOCs that were not part of this request.
    """
    pending = [c for c in completions if c is not None and c.state == PENDING]
    daily = sum(
        all(p.reason == "daily_quota" for p in c.providers if p.state == PENDING) for c in pending
    )
    waits = [c.retry_after_seconds for c in pending if c.retry_after_seconds is not None]
    wait = min(waits) if waits else next_slot_wait
    on_limit = [
        c for c in pending
        if any(p.reason == "minute_limit" and p.state == PENDING for p in c.providers)
    ]
    if on_limit:
        # Wait until a whole batch fits, not only its first request.
        wait = max(wait, next_slot_wait)
    retry_after = max(MIN_BATCH_RETRY_SECONDS, math.ceil(wait))
    estimated: Optional[int] = 0
    if daily:
        estimated = None
    elif pending:
        per_round = 60 if on_limit else MIN_BATCH_RETRY_SECONDS
        estimated = retry_after + (math.ceil(len(pending) / batch_size) - 1) * per_round
    return {
        "pending": len(pending),
        "failed": sum(c is not None and c.state == FAILED for c in completions),
        "daily_quota": daily,
        "next_batch_size": batch_size,
        "retry_after_seconds": retry_after,
        "estimated_seconds": estimated,
    }


#: Three completion requests a minute at most, below the batch request limit.
MIN_BATCH_RETRY_SECONDS = 20
