"""
Provider kullanım bilgisi.

- ``GET  /me/provider-usage``                     — kendi key'lerimin kullanımı.
- ``POST /me/provider-usage/{provider}/refresh``  — kotayı provider'dan oku
  (yalnızca VirusTotal ve ZeroBounce; 10 dakikada bir).
- ``GET  /admin/users/{id}/usage``                — bir hesabın sayıları (yalnızca manager).

Yalnızca yenileme ucu dışarı istek atar. Yanıtlarda ve logda key, key'in son
4 karakteri veya IOC bulunmaz.
"""
from __future__ import annotations

import logging
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict

from ..security.account_store import AccountStoreUnavailable, utc_day
from ..security.ai_usage import AiUsageStore
from ..security.auth import (
    AdminProtectedError,
    AuthUnavailableError,
    ProviderKeyInvalidError,
    ProviderKeyNotConfiguredError,
    ProviderUnreachableError,
)
from ..security.provider_key_check import PROVIDER_NAMES
from ..security.provider_key_vault import VaultError
from ..security.provider_quota import read_quota
from ..security.provider_usage import (
    REFRESH_SECONDS,
    Period,
    ProviderUsage,
    ProviderUsageStore,
    Source,
)
from ..security.user_auth import ROLE_ADMIN, AuthenticatedUser
from .admin_users import UserId, _manager_actor, _target, _unavailable, _utc
from .provider_keys import ProviderId, _analyst, _owner, _record, _store, _vault

log = logging.getLogger("ioc_enricher.web.auth")

router = APIRouter()


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProviderUsageView(_Strict):
    """Bilinmeyen değer ``null`` olur, 0 değil."""

    provider: ProviderId
    name: str
    key_configured: bool
    used: Optional[int]
    limit: Optional[int]
    remaining: Optional[int]
    period: Period
    resets_at: Optional[str]
    source: Optional[Source]
    measured_at: Optional[str]
    requests_today: int


class ProviderUsageList(_Strict):
    providers: List[ProviderUsageView]


class RefreshedUsage(ProviderUsageView):
    # False: the provider was not asked, or gave no usable answer.
    refreshed: bool
    next_refresh_at: Optional[str]


class MemberProviderUsage(_Strict):
    provider: ProviderId
    requests_today: int
    requests_this_month: int


class MemberUsage(_Strict):
    id: int
    day: str
    providers: List[MemberProviderUsage]
    ai_comments_today: int


def _time(at: Optional[int]) -> Optional[str]:
    return None if at is None else _utc(at)


def _fields(usage: ProviderUsage) -> dict:
    return {
        "provider": usage.provider, "name": PROVIDER_NAMES[usage.provider],
        "key_configured": usage.key_configured, "used": usage.used, "limit": usage.limit,
        "remaining": usage.remaining, "period": usage.period, "resets_at": _time(usage.resets_at),
        "source": usage.source, "measured_at": _time(usage.measured_at),
        "requests_today": usage.requests_today,
    }


@router.get(
    "/me/provider-usage", response_model=ProviderUsageList, tags=["provider-keys"],
    summary="Provider kullanımım",
)
def my_usage(request: Request, user: AuthenticatedUser = Depends(_owner)) -> ProviderUsageList:
    try:
        rows = ProviderUsageStore(_store(request)).usage(user.account_id)  # type: ignore[arg-type]
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return ProviderUsageList(providers=[ProviderUsageView(**_fields(row)) for row in rows])


@router.post(
    "/me/provider-usage/{provider}/refresh", response_model=RefreshedUsage,
    tags=["provider-keys"], summary="Kotayı provider'dan oku",
)
def refresh_usage(
    provider: Literal["virustotal", "zerobounce"],
    request: Request,
    user: AuthenticatedUser = Depends(_analyst),
) -> RefreshedUsage:
    store, user_id = _store(request), user.account_id
    usage = ProviderUsageStore(store)
    try:
        record = _record(store, user_id, provider)  # type: ignore[arg-type]
        if record is None:
            raise ProviderKeyNotConfiguredError("Bu provider için kayıtlı bir key yok.")
        vault = _vault(request)
        if vault is None:
            raise AuthUnavailableError("Provider key saklama sunucuda yapılandırılmamış.")
        try:
            api_key = vault.decrypt(user_id, provider, record.nonce, record.ciphertext)
        except VaultError:
            log.warning("provider-key-undecryptable user_id=%s provider=%s", user_id, provider)
            raise AuthUnavailableError("Kayıtlı key okunamıyor; yeniden kaydedin.") from None
        refreshed = False
        if usage.claim_refresh(user_id, provider, record.nonce):  # type: ignore[arg-type]
            answer = read_quota(provider, api_key)
            log.info(
                "provider-quota-refresh user_id=%s provider=%s result=%s",
                user_id, provider, answer if isinstance(answer, str) else "ok",
            )
            if not isinstance(answer, str):
                refreshed = usage.save_quota(user_id, provider, record.nonce, answer)  # type: ignore[arg-type]
            elif answer == "invalid":
                raise ProviderKeyInvalidError(
                    f"{PROVIDER_NAMES[provider]} bu API key'i geçersiz sayıyor. "
                    "API Key'lerim sayfasından key'i doğrulayın."
                )
            elif provider == "zerobounce":
                raise ProviderUnreachableError(
                    "ZeroBounce kalan krediyi bildirmedi; 10 dakika sonra yeniden deneyin."
                )
            # VirusTotal: our own count is shown instead.
        row = next(r for r in usage.usage(user_id) if r.provider == provider)  # type: ignore[arg-type]
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return RefreshedUsage(
        **_fields(row), refreshed=refreshed,
        next_refresh_at=None if row.attempted_at is None else _utc(row.attempted_at + REFRESH_SECONDS),
    )


@router.get(
    "/admin/users/{user_id}/usage", response_model=MemberUsage, tags=["admin"],
    summary="Hesabın kullanım sayıları",
)
def member_usage(
    request: Request,
    user_id: int = UserId,
    _actor: AuthenticatedUser = Depends(_manager_actor),
) -> MemberUsage:
    store = _store(request)
    try:
        target = _target(store, user_id)
        if target.role == ROLE_ADMIN:
            raise AdminProtectedError("Yönetici hesaplarının kullanım bilgisi gösterilmez.")
        counts = ProviderUsageStore(store).counts(user_id)
        comments = AiUsageStore(store).quota(user_id).used
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return MemberUsage(
        id=user_id, day=utc_day(store._clock()), ai_comments_today=comments,
        providers=[
            MemberProviderUsage(
                provider=c.provider, requests_today=c.today, requests_this_month=c.this_month,
            ) for c in counts
        ],
    )
