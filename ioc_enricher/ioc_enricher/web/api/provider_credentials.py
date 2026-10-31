"""
Resolve the signed-in user's own provider keys for one enrichment request.

Returns ``(credentials, cache_namespace)``: the decrypted keys by provider id
and the user's private cache namespace, or ``(None, None)`` when the caller
has no own keys (API-key callers, the bootstrap admin, users who stored none,
or no encryption key configured). A key that no longer decrypts (the
encryption key was rotated) is skipped — the server key is used instead —
and only its provider id is logged.
"""
from __future__ import annotations

import logging
from typing import Dict, Optional, Tuple

from fastapi import Request

from ...web.settings import WebSettings
from .security.account_store import AccountStoreUnavailable
from .security.provider_key_vault import VaultError
from .security.user_auth import account_store, get_current_user

log = logging.getLogger("ioc_enricher.web.auth")


def user_provider_credentials(
    request: Request, settings: WebSettings
) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    vault = getattr(request.app.state, "provider_key_vault", None)
    store = account_store(request)
    if vault is None or store is None:
        return None, None
    user = get_current_user(request, settings)
    if user is None or user.account_id is None:
        return None, None
    try:
        records = store.list_provider_keys(user.account_id)
    except AccountStoreUnavailable:
        log.warning("provider-keys-unavailable user_id=%s; using server keys", user.account_id)
        return None, None

    credentials: Dict[str, str] = {}
    for record in records:
        try:
            credentials[record.provider] = vault.decrypt(
                user.account_id, record.provider, record.nonce, record.ciphertext
            )
        except VaultError:
            log.warning(
                "provider-key-undecryptable user_id=%s provider=%s; using the server key",
                user.account_id, record.provider,
            )
    if not credentials:
        return None, None
    return credentials, f"user-{user.account_id}"
