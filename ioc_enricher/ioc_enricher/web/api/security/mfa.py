"""
Second-factor checks for two-factor sign-in (TOTP + one-time recovery codes).

* A TOTP code is accepted once: its time step must be newer than the last
  one the account used (stored accounts: ``mfa_credentials.last_step``; the
  env bootstrap admin: the shared token denylist, so every worker agrees).
* Recovery codes are stored as HMAC digests (key derived from the JWT secret,
  never equal to it) and are consumed on use.
* Failures are capped per account: after :data:`MAX_FAILURES` within
  :data:`FAILURE_WINDOW_SECONDS`, or :data:`DAILY_MAX_FAILURES` within a day,
  every attempt fails, the right code too. Only someone who already knows the
  password gets this far; it bounds their guesses to 20 a day whatever the
  number of clients (about 2% a year with the ±1-step window). The first time
  an account hits the short limit an audit record (``mfa-throttled``) is
  written.

Secrets, codes and recovery codes are never logged.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import threading
import time
from typing import Dict, List, Optional

from fastapi import Request

from ...settings import WebSettings
from . import totp
from .account_store import AccountStore, AuditEntry
from .provider_key_vault import ProviderKeyVault, VaultError
from .user_auth import (
    AuthConfigError,
    AuthenticatedUser,
    account_store,
    bootstrap_mfa_secret,
    resolve_jwt_config,
    user_subject,
)

log = logging.getLogger("ioc_enricher.web.auth")

MAX_FAILURES = 5
FAILURE_WINDOW_SECONDS = 900
DAILY_MAX_FAILURES = 20
_DAY_SECONDS = 86_400
# Longest a used bootstrap step must stay recorded (the drift window).
_STEP_RECORD_SECONDS = (2 * totp.DRIFT_STEPS + 2) * totp.STEP_SECONDS


class _MemoryFailures:
    """Failure counter for deployments without an account database."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._at: Dict[str, List[float]] = {}

    def record(self, subject: str) -> None:
        with self._lock:
            self._at.setdefault(subject, []).append(time.time())

    def recent(self, subject: str, window_seconds: int) -> int:
        now = time.time()
        with self._lock:
            kept = [t for t in self._at.get(subject, []) if t > now - _DAY_SECONDS]
            self._at[subject] = kept
            return sum(1 for t in kept if t > now - window_seconds)


_MEMORY_FAILURES = _MemoryFailures()


def vault(request: Request) -> Optional[ProviderKeyVault]:
    return getattr(request.app.state, "provider_key_vault", None)


def recovery_key(settings: WebSettings) -> bytes:
    """Key for recovery-code digests, derived from (never equal to) the JWT
    secret. Raises :class:`AuthConfigError` when no usable secret is set."""
    secret = resolve_jwt_config(settings).secret
    return hmac.new(
        secret.encode("utf-8"), b"ioc-enricher-mfa-recovery-v1", hashlib.sha256
    ).digest()


def recovery_hash(key: bytes, user_id: int, code: str) -> str:
    """Digest of a *normalised* recovery code of account *user_id*."""
    return hmac.new(key, f"{user_id}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()


def secret_for(
    settings: WebSettings, request: Request, user: AuthenticatedUser
) -> Optional[str]:
    """The *enabled* TOTP secret of *user*, or ``None``."""
    if user.account_id is None:
        return bootstrap_mfa_secret(settings)
    store, box = account_store(request), vault(request)
    if store is None or box is None:
        return None
    record = store.get_mfa(user.account_id)
    if record is None or not record.enabled:
        return None
    try:
        return box.decrypt_mfa_secret(user.account_id, record.nonce, record.ciphertext)
    except VaultError:
        log.error("mfa-secret-undecryptable: wrong or rotated encryption key")
        return None


def _recent_failures(store: Optional[AccountStore], subject: str, window_seconds: int) -> int:
    if store is None:
        return _MEMORY_FAILURES.recent(subject, window_seconds)
    return store.mfa_recent_failures(subject, window_seconds=window_seconds)


def _throttled(store: Optional[AccountStore], subject: str) -> bool:
    return (
        _recent_failures(store, subject, FAILURE_WINDOW_SECONDS) >= MAX_FAILURES
        or _recent_failures(store, subject, _DAY_SECONDS) >= DAILY_MAX_FAILURES
    )


def _record_failure(store: Optional[AccountStore], subject: str) -> None:
    if store is None:
        _MEMORY_FAILURES.record(subject)
    else:
        store.mfa_record_failure(subject)


def _claim_step(request: Request, user: AuthenticatedUser, step: int) -> bool:
    """Record *step* as used; False if it (or a newer one) already was."""
    if user.account_id is not None:
        store = account_store(request)
        return store is not None and store.mfa_claim_step(user.account_id, step)
    denylist = request.app.state.token_denylist
    subject = user_subject(user)
    if not denylist.consume(f"mfa-step:{subject}:{step}", _STEP_RECORD_SECONDS):
        return False
    # Older steps of the window can no longer be used after this one.
    for older in range(step - 2 * totp.DRIFT_STEPS, step):
        denylist.revoke(f"mfa-step:{subject}:{older}", _STEP_RECORD_SECONDS)
    return True


def verify_second_factor(
    settings: WebSettings,
    request: Request,
    user: AuthenticatedUser,
    *,
    code: Optional[str] = None,
    recovery_code: Optional[str] = None,
) -> bool:
    """
    Check one proof — a TOTP *code* or a *recovery_code* — for *user*, and
    consume it. Raises ``TokenStoreUnavailable`` (bootstrap admin, denylist
    down) and ``AccountStoreUnavailable`` for the caller to map to 503.
    """
    store = account_store(request)
    subject = user_subject(user)
    if _throttled(store, subject):
        log.warning("mfa-throttled rid=%s", getattr(request.state, "request_id", None))
        return False
    ok = False
    if code is not None:
        secret = secret_for(settings, request, user)
        step = totp.matching_step(secret, code) if secret else None
        ok = step is not None and _claim_step(request, user, step)
    elif recovery_code is not None and user.account_id is not None and store is not None:
        normalised = totp.normalize_recovery_code(recovery_code)
        if normalised is not None:
            try:
                key = recovery_key(settings)
            except AuthConfigError:
                return False
            ok = store.mfa_use_recovery_code(
                user.account_id, recovery_hash(key, user.account_id, normalised)
            )
    if not ok:
        _record_failure(store, subject)
        # Audited once, when the account first reaches the short limit (no
        # failure is recorded while throttled, so the count stops there).
        if store is not None and _recent_failures(
            store, subject, FAILURE_WINDOW_SECONDS
        ) == MAX_FAILURES:
            store.record_audit(
                AuditEntry(
                    actor=user.username, actor_account_id=user.account_id,
                    action="mfa-throttled",
                    detail=f"{MAX_FAILURES} failed codes in {FAILURE_WINDOW_SECONDS // 60} min",
                ),
                user.account_id,
            )
    return ok
