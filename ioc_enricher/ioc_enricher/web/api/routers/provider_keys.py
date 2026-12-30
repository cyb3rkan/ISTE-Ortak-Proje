"""
Kullanıcının kendi provider API key'leri — ``/me/provider-keys``.

Sözleşme: ``docs/tr/security/accounts-api-contract.md``. Rotalar (yalnızca
oturum açmış, kayıtlı hesap; her kullanıcı yalnızca kendi key'lerini görür):

- ``GET    /me/provider-keys``                   — her provider için durum.
- ``POST   /me/provider-keys/{provider}``        — key'i provider'da dener,
  yalnızca geçerliyse kaydeder / değiştirir.
- ``POST   /me/provider-keys/{provider}/check``  — key'i provider'da doğrula.
- ``DELETE /me/provider-keys/{provider}``        — key'i sil.

Yöneticiler (iki seviye de) analiz yapmaz: key kaydetme ve doğrulama 403
``admin-analysis-not-allowed`` döner. Daha önce kaydedilmiş key'ler silinmez;
listelenebilir, silinebilir ve rol geri dönünce yeniden kullanılır.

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
import time
from dataclasses import replace
from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional, Tuple, Type, Union

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ....web.settings import WebSettings
from ..deps import get_settings
from ..middleware.rate_limit import charge_provider_key_check
from ..security.account_store import (
    PROVIDER_IDS,
    AccountStore,
    AccountStoreUnavailable,
    AuditEntry,
    ProviderKeyInUse,
    ProviderKeyRecord,
)
from ..security.auth import (
    AuthError,
    AuthUnavailableError,
    ProviderAnswerError,
    ProviderKeyChangedError,
    ProviderKeyCheckBusyError,
    ProviderKeyInUseError,
    ProviderKeyInvalidError,
    ProviderKeyNotConfiguredError,
    ProviderKeyPermissionError,
    ProviderKeyRateLimitedError,
    ProviderUnreachableError,
    StoredAccountRequiredError,
)
from ..security.provider_key_check import (
    NOT_SENT,
    PROVIDER_NAMES,
    ProviderKeyChecker,
    counting,
    server_key_configured,
)
from ..security.provider_key_vault import ProviderKeyVault, VaultError
from ..security.provider_usage import ProviderUsageStore
from ..security.user_auth import (
    ROLE_ADMIN,
    AuthenticatedUser,
    account_store,
    refuse_admin_analysis,
    require_user,
)

log = logging.getLogger("ioc_enricher.web.auth")

#: Check outcomes that mean the provider refused the key itself.
_KEY_REJECTED = frozenset({"invalid", "permission_denied"})

#: A key verified this recently is not tried again: the interface asks for a
#: check right after saving, and a second request would cost quota.
VERIFIED_REUSE_SECONDS = 300

#: Why a key was not saved. Fixed text: never the key or the provider's words.
_NOT_SAVED: Dict[str, Tuple[Type[AuthError], str]] = {
    "invalid": (
        ProviderKeyInvalidError,
        "{name} bu API key'i kabul etmedi; key kaydedilmedi. Key'i kontrol edin.",
    ),
    "permission_denied": (
        ProviderKeyPermissionError,
        "{name} bu API key'in sorgu yetkisi olmadığını bildirdi; key kaydedilmedi.",
    ),
    "rate_limited": (
        ProviderKeyRateLimitedError,
        "Bu API key'in {name} limiti dolu olduğu için doğrulanamadı; key kaydedilmedi. "
        "Limit yenilenince yeniden deneyin.",
    ),
    "provider_unreachable": (
        ProviderUnreachableError,
        "{name} servisine ulaşılamadığı için key doğrulanamadı ve kaydedilmedi. "
        "Biraz sonra yeniden deneyin.",
    ),
}
_UNEXPECTED = (
    ProviderAnswerError,
    "{name} beklenmeyen bir yanıt verdi; key doğrulanamadı ve kaydedilmedi. "
    "Biraz sonra yeniden deneyin.",
)

router = APIRouter(tags=["provider-keys"], prefix="/me/provider-keys")

ProviderId = Literal["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"]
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


def _signed_in(
    request: Request, settings: WebSettings = Depends(get_settings)
) -> AuthenticatedUser:
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    return require_user(request, settings)


def _owner(user: AuthenticatedUser = Depends(_signed_in)) -> AuthenticatedUser:
    """404 when user auth is off; a signed-in *stored* account otherwise."""
    if user.account_id is None:
        raise StoredAccountRequiredError(
            "Kendi provider key'lerinizi yalnızca kayıtlı bir hesapla yönetebilirsiniz; "
            "Sistem Yöneticisi sunucu key'lerini kullanır."
        )
    return user


def _analyst(user: AuthenticatedUser = Depends(_signed_in)) -> AuthenticatedUser:
    """Like :func:`_owner`, but no administrator of either level."""
    refuse_admin_analysis(user)
    return _owner(user)


def _refuse_if_promoted(store: AccountStore, user: AuthenticatedUser) -> None:
    """403 when the account became an administrator while its key was tried
    (the check takes seconds). The store refuses the write on its own."""
    record = store.get_by_id(user.account_id)
    if record is not None and record.role == ROLE_ADMIN:
        refuse_admin_analysis(replace(user, role=ROLE_ADMIN))


def _store(request: Request) -> AccountStore:
    store = account_store(request)
    if store is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    return store


def _vault(request: Request) -> Optional[ProviderKeyVault]:
    return getattr(request.app.state, "provider_key_vault", None)


def _record(store: AccountStore, user_id: int, provider: str) -> Optional[ProviderKeyRecord]:
    return next((r for r in store.list_provider_keys(user_id) if r.provider == provider), None)


def _recently_verified(record: Optional[ProviderKeyRecord]) -> bool:
    return (
        record is not None and record.status == "verified" and record.checked_at is not None
        and 0 <= time.time() - record.checked_at < VERIFIED_REUSE_SECONDS
    )


def _busy() -> ProviderKeyCheckBusyError:
    return ProviderKeyCheckBusyError(
        "Doğrulama isteği yoğunluk nedeniyle gönderilmedi; key durumu değişmedi. "
        "Biraz sonra yeniden deneyin."
    )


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


def _in_use(store: AccountStore, user: AuthenticatedUser, provider: str) -> ProviderKeyInUseError:
    """One account per key. The other account is never named; the attempt is
    audited (provider only) so an administrator can follow it up."""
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
    return ProviderKeyInUseError(
        "Bu API key başka bir hesapta kayıtlı; bir key yalnızca tek bir hesapta "
        "kullanılabilir. Key size aitse ve çalınmış olabileceğini düşünüyorsanız "
        "provider panelinden yenileyip yeni key'i kaydedin."
    )


@router.post("/{provider}", response_model=ProviderKey, summary="Provider key doğrula ve kaydet")
def save_key(
    provider: ProviderId,
    payload: SaveProviderKey,
    request: Request,
    user: AuthenticatedUser = Depends(_analyst),
) -> Union[ProviderKey, JSONResponse]:
    """Try the key at its provider first; only an accepted key is stored (as
    ``verified``). Otherwise the key stored before stays as it is."""
    vault = _vault(request)
    if vault is None:
        raise AuthUnavailableError(
            "Provider key saklama sunucuda yapılandırılmamış; key kaydedilmedi."
        )
    store = _store(request)
    fingerprint = vault.fingerprint(provider, payload.api_key)
    try:
        before = _record(store, user.account_id, provider)
        holder = store.provider_key_holder(provider, fingerprint)
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    if holder is not None and holder != user.account_id:
        raise _in_use(store, user, provider)
    if holder == user.account_id and _recently_verified(before):
        return _view(provider, before)  # the same key, just checked

    refused = charge_provider_key_check(request, user.account_id)
    if refused is not None:
        return refused
    checker: ProviderKeyChecker = request.app.state.provider_key_checker
    # Stored only once the key itself is: a refused key's request counts for none.
    version: Dict[str, bytes] = {}
    meter = ProviderUsageStore(store).meter(user.account_id, version)
    with counting(meter.for_provider(provider)):
        status = checker(provider, payload.api_key)
    if status != "verified":
        log.info(
            "provider-key-not-saved user_id=%s provider=%s status=%s",
            user.account_id, provider, status,
        )
        if status == NOT_SENT:
            raise _busy()
        error, detail = _NOT_SAVED.get(status, _UNEXPECTED)
        raise error(detail.format(name=PROVIDER_NAMES[provider]))

    nonce, ciphertext = vault.encrypt(user.account_id, provider, payload.api_key)
    last4 = payload.api_key[-4:] if len(payload.api_key) >= _LAST4_MIN_LEN else None
    try:
        saved = store.save_verified_provider_key(
            user.account_id, provider, nonce, ciphertext, last4=last4,
            fingerprint=fingerprint, replaces=before,
        )
        if not saved:
            _refuse_if_promoted(store, user)
        record = _record(store, user.account_id, provider)
    except ProviderKeyInUse as exc:  # saved elsewhere during the check
        raise _in_use(store, user, provider) from exc
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    if not saved:
        raise ProviderKeyChangedError(
            "Kayıtlı key bu sırada değişti; yeni key kaydedilmedi. Sayfayı yenileyip "
            "yeniden deneyin."
        )
    version[provider] = nonce
    meter.flush()
    log.info("provider-key-saved user_id=%s provider=%s", user.account_id, provider)
    return _view(provider, record)


@router.post("/{provider}/check", response_model=ProviderKey, summary="Provider key doğrula")
def check_key(
    provider: ProviderId,
    request: Request,
    user: AuthenticatedUser = Depends(_analyst),
) -> Union[ProviderKey, JSONResponse]:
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
            if _recently_verified(record):
                return _view(provider, record)
            refused = charge_provider_key_check(request, user.account_id)
            if refused is not None:
                return refused
            checker: ProviderKeyChecker = request.app.state.provider_key_checker
            meter = ProviderUsageStore(store).meter(user.account_id, {provider: record.nonce})
            with counting(meter.for_provider(provider)):
                status = checker(provider, plaintext)
            meter.flush()
    if status == NOT_SENT:
        raise _busy()
    log.info("provider-key-checked user_id=%s provider=%s status=%s", user.account_id, provider, status)
    # A transient failure (rate limit, unreachable provider, unexpected
    # error) says nothing about the key: a verified key stays verified and
    # usable, with the time it was really verified; only the provider's
    # rejection takes it away.
    try:
        _refuse_if_promoted(store, user)
        if record.status == "verified" and status != "verified" and status not in _KEY_REJECTED:
            return _view(provider, record)
        if not store.set_provider_key_status(
            user.account_id, provider, status, tried=record
        ):
            log.info(
                "provider-key-check-discarded user_id=%s provider=%s: the key changed",
                user.account_id, provider,
            )
            _refuse_if_promoted(store, user)
        record = _record(store, user.account_id, provider)
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    if record is None:  # deleted during the check
        raise ProviderKeyNotConfiguredError("Bu provider için kayıtlı bir key yok.")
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
