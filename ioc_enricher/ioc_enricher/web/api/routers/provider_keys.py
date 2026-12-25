"""
Kullanıcının kendi provider API key'leri — ``/me/provider-keys``.

Sözleşme: ``docs/tr/security/accounts-api-contract.md``. Rotalar (yalnızca
oturum açmış, kayıtlı hesap; her kullanıcı yalnızca kendi key'lerini görür):

- ``GET    /me/provider-keys``                   — her provider için durum.
- ``POST   /me/provider-keys/{provider}``        — key kaydet / değiştir.
- ``POST   /me/provider-keys/{provider}/check``  — key'i provider'da doğrula.
- ``DELETE /me/provider-keys/{provider}``        — key'i sil.

Güvenlik:

- Ham key yalnızca kaydetme isteğinde alınır; AES-256-GCM ile şifrelenip
  saklanır, hiçbir yanıtta, logda veya hata mesajında geri dönmez. Yanıtta
  yalnızca durum ve (16+ karakterli key'lerde) son 4 karakter bulunur.
- Şifreleme anahtarı yapılandırılmamışsa kaydetme 503 döner; düz metin
  saklama yoktur.
- ``verified`` yalnızca gerçek provider doğrulamasından gelir.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security.account_store import (
    PROVIDER_IDS,
    AccountStore,
    AccountStoreUnavailable,
    AuditEntry,
    ProviderKeyInUse,
    ProviderKeyRecord,
)
from ..security.auth import (
    AuthUnavailableError,
    ProviderKeyInUseError,
    ProviderKeyNotConfiguredError,
    StoredAccountRequiredError,
)
from ..security.provider_key_check import (
    PROVIDER_NAMES,
    ProviderKeyChecker,
    server_key_configured,
)
from ..security.provider_key_vault import ProviderKeyVault, VaultError
from ..security.user_auth import AuthenticatedUser, account_store, require_user

log = logging.getLogger("ioc_enricher.web.auth")

#: Check outcomes that mean the provider refused the key itself.
_KEY_REJECTED = frozenset({"invalid", "permission_denied"})

router = APIRouter(tags=["provider-keys"], prefix="/me/provider-keys")

ProviderId = Literal["virustotal", "abuseipdb", "shodan", "otx", "greynoise", "zerobounce"]
KeyStatus = Literal[
    "not_configured", "saved_unverified", "verified", "invalid", "permission_denied",
    "rate_limited", "provider_unreachable", "unexpected_error",
]

# Printable ASCII without whitespace: every supported provider issues keys
# in this alphabet, and it keeps CR/LF and control characters out of headers.
_KEY_RE = re.compile(r"^[\x21-\x7e]{8,256}$")
_LAST4_MIN_LEN = 16


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SaveProviderKey(_Strict):
    api_key: str = Field(..., min_length=8, max_length=256)

    @field_validator("api_key")
    @classmethod
    def _api_key(cls, value: str) -> str:
        if not _KEY_RE.fullmatch(value):
            raise ValueError("API key boşluk veya ASCII dışı karakter içeremez")
        return value


class ProviderKey(_Strict):
    provider: ProviderId
    name: str
    status: KeyStatus
    last4: Optional[str]
    updated_at: Optional[str]
    checked_at: Optional[str]
    server_key_configured: bool


class ProviderKeyList(_Strict):
    encryption_configured: bool
    keys: List[ProviderKey]


def _iso(epoch: Optional[int]) -> Optional[str]:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _view(provider: str, record: Optional[ProviderKeyRecord]) -> ProviderKey:
    return ProviderKey(
        provider=provider,  # type: ignore[arg-type]
        name=PROVIDER_NAMES[provider],
        status=record.status if record else "not_configured",  # type: ignore[arg-type]
        last4=record.last4 if record else None,
        updated_at=_iso(record.updated_at) if record else None,
        checked_at=_iso(record.checked_at) if record else None,
        server_key_configured=server_key_configured(provider),
    )


def _owner(
    request: Request, settings: WebSettings = Depends(get_settings)
) -> AuthenticatedUser:
    """404 when user auth is off; a signed-in *stored* account otherwise."""
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    user = require_user(request, settings)
    if user.account_id is None:
        raise StoredAccountRequiredError(
            "Kendi provider key'lerinizi yalnızca kayıtlı bir hesapla yönetebilirsiniz; "
            "başlangıç yöneticisi sunucu key'lerini kullanır."
        )
    return user


def _store(request: Request) -> AccountStore:
    store = account_store(request)
    if store is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    return store


def _vault(request: Request) -> Optional[ProviderKeyVault]:
    return getattr(request.app.state, "provider_key_vault", None)


def _record(store: AccountStore, user_id: int, provider: str) -> Optional[ProviderKeyRecord]:
    return next((r for r in store.list_provider_keys(user_id) if r.provider == provider), None)


def _unavailable() -> AuthUnavailableError:
    return AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")


@router.get("", response_model=ProviderKeyList, summary="Provider key'lerim")
def list_keys(request: Request, user: AuthenticatedUser = Depends(_owner)) -> ProviderKeyList:
    try:
        records = {r.provider: r for r in _store(request).list_provider_keys(user.account_id)}
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    return ProviderKeyList(
        encryption_configured=_vault(request) is not None,
        keys=[_view(p, records.get(p)) for p in PROVIDER_IDS],
    )


@router.post("/{provider}", response_model=ProviderKey, summary="Provider key kaydet")
def save_key(
    provider: ProviderId,
    payload: SaveProviderKey,
    request: Request,
    user: AuthenticatedUser = Depends(_owner),
) -> ProviderKey:
    vault = _vault(request)
    if vault is None:
        raise AuthUnavailableError(
            "Provider key saklama sunucuda yapılandırılmamış; key kaydedilmedi."
        )
    store = _store(request)
    nonce, ciphertext = vault.encrypt(user.account_id, provider, payload.api_key)
    last4 = payload.api_key[-4:] if len(payload.api_key) >= _LAST4_MIN_LEN else None
    try:
        store.save_provider_key(
            user.account_id, provider, nonce, ciphertext, last4=last4,
            fingerprint=vault.fingerprint(provider, payload.api_key),
        )
        record = _record(store, user.account_id, provider)
    except ProviderKeyInUse as exc:
        # One account per key. The other account is never named; the attempt
        # is audited (provider only) so an administrator can follow it up.
        try:
            store.record_audit(
                AuditEntry(
                    actor=user.username, actor_account_id=user.account_id,
                    action="provider-key-duplicate", detail=provider,
                ),
                user.account_id,
            )
        except AccountStoreUnavailable:
            log.warning("provider-key-duplicate-audit-skipped user_id=%s", user.account_id)
        log.warning("provider-key-duplicate user_id=%s provider=%s", user.account_id, provider)
        raise ProviderKeyInUseError(
            "Bu API key başka bir hesapta kayıtlı; bir key yalnızca tek bir hesapta "
            "kullanılabilir. Key size aitse ve çalınmış olabileceğini düşünüyorsanız "
            "provider panelinden yenileyip yeni key'i kaydedin."
        ) from exc
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    log.info("provider-key-saved user_id=%s provider=%s", user.account_id, provider)
    return _view(provider, record)


@router.post("/{provider}/check", response_model=ProviderKey, summary="Provider key doğrula")
def check_key(
    provider: ProviderId,
    request: Request,
    user: AuthenticatedUser = Depends(_owner),
) -> ProviderKey:
    store = _store(request)
    try:
        record = _record(store, user.account_id, provider)
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    if record is None:
        raise ProviderKeyNotConfiguredError("Bu provider için kayıtlı bir key yok.")

    vault = _vault(request)
    status = "unexpected_error"
    if vault is not None:
        try:
            plaintext = vault.decrypt(user.account_id, provider, record.nonce, record.ciphertext)
        except VaultError:
            log.warning("provider-key-undecryptable user_id=%s provider=%s", user.account_id, provider)
        else:
            checker: ProviderKeyChecker = request.app.state.provider_key_checker
            status = checker(provider, plaintext)
    # A transient failure (rate limit, unreachable provider, unexpected
    # error) says nothing about the key: a verified key stays verified and
    # usable; only the provider's rejection takes it away.
    if record.status == "verified" and status not in _KEY_REJECTED:
        status = "verified"
    try:
        store.set_provider_key_status(user.account_id, provider, status)
        record = _record(store, user.account_id, provider)
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    log.info("provider-key-checked user_id=%s provider=%s status=%s", user.account_id, provider, status)
    return _view(provider, record)


@router.delete("/{provider}", response_model=ProviderKey, summary="Provider key sil")
def delete_key(
    provider: ProviderId,
    request: Request,
    user: AuthenticatedUser = Depends(_owner),
) -> ProviderKey:
    try:
        _store(request).delete_provider_key(user.account_id, provider)
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    log.info("provider-key-deleted user_id=%s provider=%s", user.account_id, provider)
    return _view(provider, None)
