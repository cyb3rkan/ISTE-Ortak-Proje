"""
Which provider credentials one enrichment request runs with.

Administrators (both levels) do not analyse: ``403 admin-analysis-not-allowed``.

Strict own-key mode (product decision): any other signed-in user enriches
only with their own *verified* provider keys. Keys that
were saved but never verified, failed their check or no longer decrypt are not
used, and the server keys are never a fallback. Without a usable key the
request is refused with ``403 provider-key-required``.

The check is the FastAPI dependency :func:`enrichment_credentials`, so it runs
before the route body — before any IOC unit is charged and before any
provider is called.

API-key (server-to-server) clients, and the local development bypass, keep
the server keys, with a cache namespace private to the caller.
"""
from __future__ import annotations

import hashlib
import logging
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Dict, Iterator, Optional

from fastapi import Depends, Request

from ...providers.usage import UsageMeter
from ...web.settings import WebSettings
from .deps import get_settings
from .security.account_store import AccountStoreUnavailable
from .security.auth import AuthForbiddenError, AuthUnavailableError, Principal
from .security.provider_key_vault import VaultError
from .security.provider_usage import ProviderUsageStore
from .security.user_auth import (
    account_store,
    get_current_user,
    refuse_admin_analysis,
    require_api_key_or_user,
)

log = logging.getLogger("ioc_enricher.web.auth")

#: The only stored key status that may be used for enrichment.
USABLE_KEY_STATUS = "verified"


class ProviderKeyRequiredError(AuthForbiddenError):
    """The signed-in user has no verified provider key to enrich with."""

    title = "Provider key gerekli"
    err_type = "provider-key-required"


_NO_VERIFIED_KEY = (
    "Analiz için en az bir doğrulanmış provider API key'i gerekli. "
    "API Key'lerim sayfasından key ekleyip doğrulayın."
)
_NO_STORED_ACCOUNT = (
    "Analiz için kayıtlı bir hesapla giriş yapıp API Key'lerim sayfasından "
    "doğrulanmış bir provider key'i ekleyin."
)
_UNAVAILABLE = "Provider key'leri şu anda okunamıyor; analiz yapılamadı."
_NO_VAULT = "Provider key saklama sunucuda yapılandırılmamış; analiz yapılamıyor."


@dataclass(frozen=True)
class EnrichmentCredentials:
    """Keys by provider id (``None``: the server keys) and the cache namespace."""

    credentials: Optional[Dict[str, str]] = field(repr=False)
    cache_namespace: str
    # Counts the requests sent with *credentials* (None: the server keys).
    usage: Optional[UsageMeter] = field(default=None, repr=False, compare=False)

    @contextmanager
    def metered(self) -> Iterator[Dict[str, UsageMeter]]:
        """The service's ``usage`` argument; stores the counts at the end,
        in one write, whatever happened to the enrichment."""
        try:
            yield {} if self.usage is None else {"usage": self.usage}
        finally:
            if self.usage is not None:
                self.usage.flush()


def enrichment_credentials(
    request: Request,
    settings: WebSettings = Depends(get_settings),
    principal: Principal = Depends(require_api_key_or_user),
) -> EnrichmentCredentials:
    """Dependency: the credentials this request enriches with, or 403/503."""
    if principal.auth_type != "user":
        # Server-to-server clients (and the development bypass) use the
        # server keys, cached privately per caller.
        return EnrichmentCredentials(None, principal_cache_namespace(request, principal.subject))

    user = get_current_user(request, settings)
    if user is None:  # pragma: no cover - the principal was just authenticated
        raise ProviderKeyRequiredError(_NO_VERIFIED_KEY)
    refuse_admin_analysis(user)
    if user.account_id is None:
        raise ProviderKeyRequiredError(_NO_STORED_ACCOUNT)

    vault = getattr(request.app.state, "provider_key_vault", None)
    store = account_store(request)
    if vault is None or store is None:
        raise AuthUnavailableError(_NO_VAULT)
    try:
        records = store.list_provider_keys(user.account_id)
    except AccountStoreUnavailable as exc:
        log.warning("provider-keys-unavailable user_id=%s", user.account_id)
        raise AuthUnavailableError(_UNAVAILABLE) from exc

    credentials: Dict[str, str] = {}
    versions: Dict[str, bytes] = {}
    for record in records:
        if record.status != USABLE_KEY_STATUS:
            continue
        try:
            credentials[record.provider] = vault.decrypt(
                user.account_id, record.provider, record.nonce, record.ciphertext
            )
            versions[record.provider] = record.nonce
        except VaultError:
            log.warning(
                "provider-key-undecryptable user_id=%s provider=%s; not used",
                user.account_id, record.provider,
            )
    if not credentials:
        raise ProviderKeyRequiredError(_NO_VERIFIED_KEY)
    return EnrichmentCredentials(
        credentials, own_key_namespace(user.account_id, versions),
        ProviderUsageStore(store).meter(user.account_id, versions),
    )


def own_key_namespace(account_id: int, versions: Dict[str, bytes]) -> str:
    """
    ``user-<id>-<fingerprint of the stored keys>``: a result produced with
    fewer providers, or with a key that has been replaced (say, a rejected
    one), is not served once the user's keys change. *versions* maps provider
    ids to the encryption nonce of the stored key, which is new for every
    saved key and says nothing about it. The key itself never enters.
    """
    providers = ",".join(f"{name}:{versions[name].hex()}" for name in sorted(versions))
    return f"user-{account_id}-" + hashlib.sha256(providers.encode("utf-8")).hexdigest()[:12]


def principal_cache_namespace(request: Request, subject: Optional[str]) -> str:
    """
    The private cache namespace for a caller enriching with the server keys.

    Results are cached per principal rather than shared: a shared entry tells
    the next caller (through ``from_cache``, its timestamp and the response
    time) that someone else looked the IOC up. API-key clients are told apart
    by their per-key quota identity (``request.state.quota_subject``), since
    they all share the ``api_key`` subject. Only a digest is used, so no
    account name appears in cache keys. Distinct from the own-key namespace
    (``user-<id>-...``), so own-key and server-key results never mix.
    """
    identity = getattr(request.state, "quota_subject", None) or subject or "anonymous"
    return "principal-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
