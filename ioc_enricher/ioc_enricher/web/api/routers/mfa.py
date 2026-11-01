"""
İki aşamalı doğrulama (TOTP) kurulumu — oturum açmış kullanıcının kendi hesabı.

Rotalar (``{api_prefix}/me/mfa`` altında, kullanıcı JWT'si ile; yönetici MFA
zorunluluğu bu rotalara uygulanmaz ki kurulabilsin):

- ``GET  /me/mfa``          — durum: etkin mi, bekleyen kurulum var mı, kalan kurtarma kodu.
- ``POST /me/mfa/setup``    — ``{password}`` ile yeni secret (bekleyen); yanıtta base32 secret
                              ve otpauth URI. Parola istenir: çalınmış bir access token tek
                              başına hesabı saldırganın uygulamasına bağlayamaz.
- ``POST /me/mfa/activate`` — ``{code}`` ile etkinleştirir; 10 kurtarma kodu bir kez döner.
- ``POST /me/mfa/disable``  — ``{password, code | recovery_code}`` ile kapatır.

Güvenlik: secret yalnızca şifreli (AES-GCM, hesap kimliğine bağlı AAD) saklanır;
şifreleme anahtarı yoksa kurulum 503 döner, düz metne asla düşmez. Kurtarma
kodlarının yalnızca HMAC özeti tutulur. Secret, kod ve kurtarma kodu loglanmaz;
secret ve kodları taşıyan yanıtlar önbelleğe alınmaz. Etkinleştirme ve kapatma
denetim kaydına yazılır. Env bootstrap admin'in secret'ı env'dedir
(``IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET``); bu rotalarla kurulamaz.
"""
from __future__ import annotations

import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security import totp
from ..security.account_store import AccountStore, AccountStoreUnavailable, AuditEntry
from ..security.auth import (
    AuthUnavailableError,
    CurrentPasswordInvalidError,
    InvalidCodeError,
    MfaStateError,
    MfaUnavailableError,
    StoredAccountRequiredError,
)
from ..security.mfa import recovery_hash, recovery_key, vault, verify_second_factor
from ..security.password import verify_password
from ..security.provider_key_vault import VaultError
from ..security.token_store import TokenStoreUnavailable
from ..security.user_auth import (
    AuthConfigError,
    AuthenticatedUser,
    account_store,
    bootstrap_mfa_secret,
    require_user,
)

log = logging.getLogger("ioc_enricher.web.auth")

router = APIRouter(tags=["mfa"], prefix="/me/mfa")

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_CODE = Field(..., pattern=r"^[0-9]{6}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class MfaStatus(_Strict):
    enabled: bool
    pending: bool
    recovery_codes_left: int


class SetupRequest(_Strict):
    password: str = Field(..., min_length=1, max_length=256)


class MfaSetup(_Strict):
    secret: str
    otpauth_uri: str


class ActivateRequest(_Strict):
    code: str = _CODE


class RecoveryCodes(_Strict):
    recovery_codes: List[str]


class DisableRequest(_Strict):
    password: str = Field(..., min_length=1, max_length=256)
    code: Optional[str] = Field(None, pattern=r"^[0-9]{6}$")
    recovery_code: Optional[str] = Field(None, min_length=1, max_length=64)

    @model_validator(mode="after")
    def _one_proof(self) -> "DisableRequest":
        if (self.code is None) == (self.recovery_code is None):
            raise ValueError("send exactly one of code or recovery_code")
        return self


class Disabled(_Strict):
    enabled: bool = False


def _user(request: Request, settings: WebSettings = Depends(get_settings)) -> AuthenticatedUser:
    return require_user(request, settings)


def _stored(user: AuthenticatedUser) -> int:
    if user.account_id is None:
        raise StoredAccountRequiredError(
            "Başlangıç yöneticisinin ikinci adımı ortam değişkeniyle "
            "(IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET) yapılandırılır."
        )
    return user.account_id


def _store(request: Request) -> AccountStore:
    store = account_store(request)
    if store is None:
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    return store


def _unavailable() -> AuthUnavailableError:
    return AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")


def _audit(user: AuthenticatedUser, action: str) -> AuditEntry:
    return AuditEntry(actor=user.username, actor_account_id=user.account_id, action=action)


@router.get("", response_model=MfaStatus, summary="İki aşamalı doğrulama durumu")
def status(
    request: Request,
    user: AuthenticatedUser = Depends(_user),
    settings: WebSettings = Depends(get_settings),
) -> MfaStatus:
    if user.account_id is None:
        return MfaStatus(
            enabled=bootstrap_mfa_secret(settings) is not None, pending=False,
            recovery_codes_left=0,
        )
    store = _store(request)
    try:
        record = store.get_mfa(user.account_id)
        left = store.mfa_recovery_codes_left(user.account_id) if record else 0
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    return MfaStatus(
        enabled=bool(record and record.enabled),
        pending=bool(record and not record.enabled),
        recovery_codes_left=left if record and record.enabled else 0,
    )


@router.post("/setup", response_model=MfaSetup, summary="İki aşamalı doğrulamayı kur")
def setup(
    payload: SetupRequest,
    request: Request,
    response: Response,
    user: AuthenticatedUser = Depends(_user),
) -> MfaSetup:
    user_id = _stored(user)
    store = _store(request)
    try:
        record = store.get_by_id(user_id)
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    if record is None or not verify_password(payload.password, record.password_hash):
        raise CurrentPasswordInvalidError("Mevcut parola hatalı.")
    box = vault(request)
    if box is None:
        raise MfaUnavailableError(
            "İki aşamalı doğrulama bu sunucuda yapılandırılmamış (şifreleme anahtarı yok)."
        )
    secret = totp.generate_secret()
    nonce, ciphertext = box.encrypt_mfa_secret(user_id, secret)
    try:
        started = store.mfa_begin(user_id, nonce, ciphertext)
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    if not started:
        raise MfaStateError("İki aşamalı doğrulama zaten etkin; yenisi için önce kapatın.")
    response.headers.update(_NO_STORE)
    return MfaSetup(secret=secret, otpauth_uri=totp.otpauth_uri(secret, user.username))


@router.post("/activate", response_model=RecoveryCodes, summary="Kodla etkinleştir")
def activate(
    payload: ActivateRequest,
    request: Request,
    response: Response,
    user: AuthenticatedUser = Depends(_user),
    settings: WebSettings = Depends(get_settings),
) -> RecoveryCodes:
    user_id = _stored(user)
    store = _store(request)
    box = vault(request)
    try:
        record = store.get_mfa(user_id)
        if record is None or record.enabled:
            raise MfaStateError("Etkinleştirilecek bekleyen bir kurulum yok.")
        if box is None:
            raise MfaUnavailableError("İki aşamalı doğrulama bu sunucuda yapılandırılmamış.")
        try:
            secret = box.decrypt_mfa_secret(user_id, record.nonce, record.ciphertext)
        except VaultError as exc:
            raise MfaStateError("Kurulum okunamadı; yeniden başlatın.") from exc
        step = totp.matching_step(secret, payload.code)
        if step is None:
            raise InvalidCodeError("Kod geçersiz; uygulamadaki güncel kodu girin.")
        try:
            key = recovery_key(settings)
        except AuthConfigError as exc:
            raise _unavailable() from exc
        codes = totp.generate_recovery_codes()
        hashes = [
            recovery_hash(key, user_id, totp.normalize_recovery_code(c)) for c in codes
        ]
        if not store.mfa_activate(user_id, step, hashes, audit=_audit(user, "mfa-enable")):
            raise MfaStateError("Etkinleştirilecek bekleyen bir kurulum yok.")
    except AccountStoreUnavailable as exc:
        raise _unavailable() from exc
    log.info("mfa-enabled rid=%s", getattr(request.state, "request_id", None))
    response.headers.update(_NO_STORE)
    return RecoveryCodes(recovery_codes=codes)


@router.post("/disable", response_model=Disabled, summary="İki aşamalı doğrulamayı kapat")
def disable(
    payload: DisableRequest,
    request: Request,
    user: AuthenticatedUser = Depends(_user),
    settings: WebSettings = Depends(get_settings),
) -> Disabled:
    user_id = _stored(user)
    store = _store(request)
    try:
        record = store.get_by_id(user_id)
        if record is None or not verify_password(payload.password, record.password_hash):
            raise CurrentPasswordInvalidError("Mevcut parola hatalı.")
        if not record.mfa_enabled:
            raise MfaStateError("İki aşamalı doğrulama etkin değil.")
        if not verify_second_factor(
            settings, request, user, code=payload.code, recovery_code=payload.recovery_code,
        ):
            raise InvalidCodeError("Kod geçersiz veya kullanılmış.")
        store.mfa_disable(user_id, audit=_audit(user, "mfa-disable"))
    except (AccountStoreUnavailable, TokenStoreUnavailable) as exc:
        raise _unavailable() from exc
    log.info("mfa-disabled rid=%s", getattr(request.state, "request_id", None))
    return Disabled()
