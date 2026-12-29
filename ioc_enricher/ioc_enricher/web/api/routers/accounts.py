"""
Hesap uç noktaları: kayıt, e-posta doğrulama, parola sıfırlama.

Sözleşme: ``docs/tr/security/accounts-api-contract.md``. Rotalar (tümü
``{api_prefix}/auth`` altında):

- ``GET  /auth/registration``        — kayıt açık mı, e-posta yapılandırılmış mı.
- ``POST /auth/register``            — yeni hesap (her zaman ``user`` rolü).
- ``POST /auth/verify-email``        — e-posta doğrulama kodu.
- ``POST /auth/resend-verification`` — yeni doğrulama kodu.
- ``POST /auth/forgot-password``     — parola sıfırlama kodu.
- ``POST /auth/reset-password``      — kodla yeni parola.

Güvenlik:

- İstek modelleri ``extra="forbid"``: ``role`` gibi alanlar 422 ile reddedilir.
- E-posta varlığı sızmaz: register (kayıtlı e-posta), resend ve forgot her
  durumda aynı yanıtı döner; kod hataları tek bir ``invalid-code`` yanıtıdır.
- Kodlar 8 haneli, süreli, tek kullanımlık ve deneme sınırlıdır; veritabanında
  yalnızca JWT sırrından türetilmiş anahtarla alınmış HMAC özeti tutulur.
- E-posta yapılandırılmamışsa yanıt ``email_delivery: "not_configured"`` der;
  hiçbir şey "gönderildi" gibi gösterilmez.
- Kod, parola, parola hash'i veya e-posta adresi loglanmaz.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
from typing import Literal, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ....web.settings import WebSettings
from ..deps import get_settings
from ..security.account_store import (
    PURPOSE_EMAIL_VERIFICATION,
    PURPOSE_PASSWORD_RESET,
    AccountRecord,
    AccountStore,
    AccountStoreUnavailable,
    EmailTaken,
    RegistrationClosed,
    UsernameTaken,
)
from ..security.auth import (
    AuthUnavailableError,
    InvalidCodeError,
    RegistrationClosedError,
    UsernameTakenError,
)
from ..security.mailer import Mailer
from ..security.password import hash_password
from ..security.password_policy import common_password_problem
from ..security.user_auth import (
    AuthConfigError,
    account_store,
    is_reserved_username,
    resolve_jwt_config,
)

log = logging.getLogger("ioc_enricher.web.auth")

router = APIRouter(tags=["auth"], prefix="/auth")

CODE_MAX_ATTEMPTS = 5
CODE_RESEND_COOLDOWN_SECONDS = 60
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")
# Pragmatic ASCII address check (no extra dependency). Rejects whitespace and
# CR/LF, so a value can never inject a mail header.
_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
# 8 digits: brute force is bounded by issuance (10 codes per purpose per day,
# 5 guesses each) without any account lockout; 50 guesses in 10^8 keeps the
# daily success odds around 5e-7.
CODE_DIGITS = 8
_CODE_RE = re.compile(rf"^[0-9]{{{CODE_DIGITS}}}$")
# Shortest identity fragment the password may not contain.
_MIN_IDENTITY_FRAGMENT = 4

EmailDelivery = Literal["configured", "not_configured"]


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _normalize_email(value: str) -> str:
    email = value.strip().lower()
    if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
        raise ValueError("geçerli bir e-posta adresi girin")
    return email


def _check_password(password: str, *identities: Optional[str]) -> str:
    if not password.strip():
        raise ValueError("parola yalnızca boşluktan oluşamaz")
    lowered = password.casefold()
    for identity in identities:
        if identity and len(identity) >= _MIN_IDENTITY_FRAGMENT and identity.casefold() in lowered:
            raise ValueError("parola kullanıcı adınızı veya e-posta adresinizi içeremez")
    problem = common_password_problem(password)
    if problem:
        raise ValueError(problem)
    return password


def _local_part(email: Optional[str]) -> Optional[str]:
    return email.split("@", 1)[0] if email and "@" in email else None


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class _EmailField(_Strict):
    email: str = Field(..., min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        return _normalize_email(value)


class _CodeField(_EmailField):
    code: str = Field(..., min_length=CODE_DIGITS, max_length=CODE_DIGITS)

    @field_validator("code")
    @classmethod
    def _code(cls, value: str) -> str:
        if not _CODE_RE.fullmatch(value):
            raise ValueError(f"kod {CODE_DIGITS} haneli bir sayı olmalıdır")
        return value


class RegisterRequest(_EmailField):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)
    # What the registrant *asks* for. "analyst" (SOC) only records a request
    # for an administrator; the account always starts as "user". "admin" can
    # never be requested.
    requested_role: Literal["user", "analyst"] = "user"

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        if not _USERNAME_RE.fullmatch(value):
            raise ValueError(
                "kullanıcı adı 3-32 karakter olmalı; harf, rakam, '.', '_' veya "
                "'-' içerebilir ve harf ya da rakamla başlamalıdır"
            )
        return value

    @model_validator(mode="after")
    def _password_policy(self) -> "RegisterRequest":
        _check_password(self.password, self.username, _local_part(self.email))
        return self


class EmailRequest(_EmailField):
    pass


class VerifyEmailRequest(_CodeField):
    pass


class ResetPasswordRequest(_CodeField):
    new_password: str = Field(
        ..., min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH
    )

    @model_validator(mode="after")
    def _password_policy(self) -> "ResetPasswordRequest":
        _check_password(self.new_password, _local_part(self.email))
        return self


class RegistrationStatus(_Strict):
    registration_enabled: bool
    email_delivery: EmailDelivery


class RegisterResponse(_Strict):
    status: Literal["verification_pending"] = "verification_pending"
    email_delivery: EmailDelivery


class AcceptedResponse(_Strict):
    status: Literal["accepted"] = "accepted"
    email_delivery: EmailDelivery


class VerifyEmailResponse(_Strict):
    email_verified: bool = True


class ResetPasswordResponse(_Strict):
    password_reset: bool = True


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ensure_user_auth_enabled(settings: WebSettings) -> None:
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")


def _require_store(request: Request) -> AccountStore:
    store = account_store(request)
    if store is None:
        log.error("account-store-unavailable: no accounts database is configured")
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")
    return store


def _code_key(settings: WebSettings) -> bytes:
    """Key for code digests, derived from (never equal to) the JWT secret."""
    try:
        secret = resolve_jwt_config(settings).secret
    except AuthConfigError as exc:
        log.error("auth-misconfigured: %s", exc)
        raise AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.") from exc
    return hmac.new(
        secret.encode("utf-8"), b"ioc-enricher-account-codes-v1", hashlib.sha256
    ).digest()


def _code_hash(key: bytes, purpose: str, user_id: int, code: str) -> str:
    message = f"{purpose}:{user_id}:{code}".encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _new_code() -> str:
    return f"{secrets.randbelow(10 ** CODE_DIGITS):0{CODE_DIGITS}d}"


def _mailer(request: Request) -> Mailer:
    return request.app.state.mailer


def _delivery(mailer: Mailer) -> EmailDelivery:
    return "configured" if mailer.configured else "not_configured"


def _deliver(mailer: Mailer, kind: str, to: str, subject: str, body: str) -> None:
    """Background task: send, and log only the failure type — never the
    address, the body or the code."""
    try:
        mailer.send(to, subject, body)
    except Exception as exc:  # noqa: BLE001 — delivery must never raise
        log.warning("account-email-failed kind=%s error=%s", kind, type(exc).__name__)


def _code_ttl_minutes(settings: WebSettings, purpose: str) -> int:
    if purpose == PURPOSE_EMAIL_VERIFICATION:
        return settings.email_verification_ttl_minutes
    return settings.password_reset_ttl_minutes


def _queue_code(
    background: BackgroundTasks, mailer: Mailer, settings: WebSettings,
    record: AccountRecord, purpose: str, code: str,
) -> None:
    """Queue the e-mail that carries an issued *code* to the account."""
    if purpose == PURPOSE_EMAIL_VERIFICATION:
        subject = "IOC Enricher — e-posta doğrulama kodu"
        intro = "IOC Enricher hesabınızı doğrulamak için bu kodu kullanın"
    else:
        subject = "IOC Enricher — parola sıfırlama kodu"
        intro = "IOC Enricher parolanızı sıfırlamak için bu kodu kullanın"
    body = (
        f"Merhaba {record.username},\n\n"
        f"{intro}:\n\n    {code}\n\n"
        f"Kod {_code_ttl_minutes(settings, purpose)} dakika geçerlidir ve yalnızca "
        "bir kez kullanılabilir.\n"
        "Bu isteği siz yapmadıysanız bu e-postayı yok sayabilirsiniz.\n"
    )
    background.add_task(_deliver, mailer, purpose, record.email, subject, body)


def _send_code(
    background: BackgroundTasks,
    mailer: Mailer,
    settings: WebSettings,
    store: AccountStore,
    record: AccountRecord,
    purpose: str,
    *,
    cooldown_seconds: int,
) -> None:
    """Issue a fresh code for *purpose* and queue its e-mail. Nothing is
    issued when delivery is not configured — an unsendable code is useless."""
    if not mailer.configured:
        return
    ttl_minutes = _code_ttl_minutes(settings, purpose)
    code = _new_code()
    issued = store.issue_code(
        record.id,
        purpose,
        _code_hash(_code_key(settings), purpose, record.id, code),
        ttl_seconds=ttl_minutes * 60,
        cooldown_seconds=cooldown_seconds,
    )
    if issued:
        _queue_code(background, mailer, settings, record, purpose, code)


DUPLICATE_NOTICE_COOLDOWN_SECONDS = 86_400


def _claim_duplicate_notice(store: AccountStore, email: str) -> bool:
    """May the owner of *email* be told about another registration attempt
    now? (At most once per day; never on a store error.)"""
    try:
        record = store.get_by_email(email)
        return record is not None and store.claim_notice(
            record.id, "duplicate_registration",
            cooldown_seconds=DUPLICATE_NOTICE_COOLDOWN_SECONDS,
        )
    except AccountStoreUnavailable:
        log.warning("duplicate-registration-notice-skipped: account store unavailable")
        return False


def _unavailable(exc: AccountStoreUnavailable) -> AuthUnavailableError:
    return AuthUnavailableError("Hesap işlemleri geçici olarak kullanılamıyor.")


def _registration_enabled(request: Request, settings: WebSettings) -> bool:
    """Would ``POST /auth/register`` accept an account now? Both the
    environment and the administrators' switch must allow it."""
    store = account_store(request)
    if not settings.registration_enabled or store is None:
        return False
    try:
        return store.registration_open()
    except AccountStoreUnavailable:
        return False


def _registration_closed() -> RegistrationClosedError:
    return RegistrationClosedError("Yeni kayıtlar yönetici tarafından geçici olarak kapatıldı.")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.get(
    "/registration", response_model=RegistrationStatus, summary="Kayıt durumu"
)
def registration_status(
    request: Request, settings: WebSettings = Depends(get_settings)
) -> RegistrationStatus:
    _ensure_user_auth_enabled(settings)
    return RegistrationStatus(
        registration_enabled=_registration_enabled(request, settings),
        email_delivery=_delivery(_mailer(request)),
    )


@router.post(
    "/register", status_code=202, response_model=RegisterResponse, summary="Hesap oluştur"
)
def register(
    payload: RegisterRequest,
    request: Request,
    background: BackgroundTasks,
    settings: WebSettings = Depends(get_settings),
) -> RegisterResponse:
    _ensure_user_auth_enabled(settings)
    if not settings.registration_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    store = _require_store(request)
    try:
        if not store.registration_open():
            raise _registration_closed()
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    _code_key(settings)  # fail closed (503) before creating anything
    mailer = _mailer(request)

    if is_reserved_username(settings, payload.username):
        raise UsernameTakenError("Bu kullanıcı adı kullanılamıyor.")

    password_hash = hash_password(payload.password)
    try:
        # Rol istekten asla alınmaz: public kayıt her zaman "user". SOC seçimi
        # yalnızca yönetici onayı bekleyen bir talep olarak kaydedilir.
        record = store.create_user(
            username=payload.username,
            email=payload.email,
            password_hash=password_hash,
            requested_role="analyst" if payload.requested_role == "analyst" else None,
            require_open=True,
        )
        _send_code(
            background, mailer, settings, store, record, PURPOSE_EMAIL_VERIFICATION,
            cooldown_seconds=0,
        )
    except RegistrationClosed as exc:  # closed since the check above
        raise _registration_closed() from exc
    except UsernameTaken as exc:
        raise UsernameTakenError("Bu kullanıcı adı kullanılamıyor.") from exc
    except EmailTaken:
        # Aynı yanıt: e-postanın kayıtlı olduğu sızmaz. Adres sahibi
        # bilgilendirilir — 24 saatte en fazla bir kez, böylece tekrar tekrar
        # kayıt denenerek adrese e-posta yağdırılamaz.
        if mailer.configured and _claim_duplicate_notice(store, payload.email):
            background.add_task(
                _deliver, mailer, "duplicate_registration", payload.email,
                "IOC Enricher — kayıt denemesi",
                "Merhaba,\n\nBu e-posta adresiyle yeni bir IOC Enricher hesabı "
                "oluşturulmak istendi, ancak adres zaten kayıtlı.\n"
                "Parolanızı hatırlamıyorsanız giriş ekranındaki "
                "\"Parolamı unuttum\" bağlantısını kullanın. Bu isteği siz "
                "yapmadıysanız bu e-postayı yok sayabilirsiniz.\n",
            )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return RegisterResponse(email_delivery=_delivery(mailer))


@router.post(
    "/verify-email", response_model=VerifyEmailResponse, summary="E-posta doğrula"
)
def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    settings: WebSettings = Depends(get_settings),
) -> VerifyEmailResponse:
    _ensure_user_auth_enabled(settings)
    store = _require_store(request)
    key = _code_key(settings)
    try:
        record = store.get_by_email(payload.email)
        ok = record is not None and record.is_active and store.verify_email(
            record.id,
            _code_hash(key, PURPOSE_EMAIL_VERIFICATION, record.id, payload.code),
            max_attempts=CODE_MAX_ATTEMPTS,
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if not ok:
        raise InvalidCodeError("Kod geçersiz veya süresi dolmuş.")
    return VerifyEmailResponse()


@router.post(
    "/resend-verification", status_code=202, response_model=AcceptedResponse,
    summary="Doğrulama kodunu yeniden gönder",
)
def resend_verification(
    payload: EmailRequest,
    request: Request,
    background: BackgroundTasks,
    settings: WebSettings = Depends(get_settings),
) -> AcceptedResponse:
    _ensure_user_auth_enabled(settings)
    store = _require_store(request)
    mailer = _mailer(request)
    try:
        record = store.get_by_email(payload.email)
        if record is not None and record.is_active and not record.email_verified:
            _send_code(
                background, mailer, settings, store, record, PURPOSE_EMAIL_VERIFICATION,
                cooldown_seconds=CODE_RESEND_COOLDOWN_SECONDS,
            )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AcceptedResponse(email_delivery=_delivery(mailer))


@router.post(
    "/forgot-password", status_code=202, response_model=AcceptedResponse,
    summary="Parola sıfırlama kodu iste",
)
def forgot_password(
    payload: EmailRequest,
    request: Request,
    background: BackgroundTasks,
    settings: WebSettings = Depends(get_settings),
) -> AcceptedResponse:
    _ensure_user_auth_enabled(settings)
    store = _require_store(request)
    mailer = _mailer(request)
    try:
        record = store.get_by_email(payload.email)
        if (
            record is not None
            and record.is_active
            and not is_reserved_username(settings, record.username)
        ):
            _send_code(
                background, mailer, settings, store, record, PURPOSE_PASSWORD_RESET,
                cooldown_seconds=CODE_RESEND_COOLDOWN_SECONDS,
            )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AcceptedResponse(email_delivery=_delivery(mailer))


@router.post(
    "/reset-password", response_model=ResetPasswordResponse, summary="Parolayı sıfırla"
)
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    settings: WebSettings = Depends(get_settings),
) -> ResetPasswordResponse:
    _ensure_user_auth_enabled(settings)
    store = _require_store(request)
    key = _code_key(settings)
    # Hash first, whatever the address: the Argon2 cost must not tell a
    # registered e-mail from an unknown one.
    new_hash = hash_password(payload.new_password)
    try:
        record = store.get_by_email(payload.email)
        ok = record is not None and record.is_active and store.reset_password(
            record.id,
            _code_hash(key, PURPOSE_PASSWORD_RESET, record.id, payload.code),
            new_hash,
            max_attempts=CODE_MAX_ATTEMPTS,
        )
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if not ok:
        raise InvalidCodeError("Kod geçersiz veya süresi dolmuş.")
    log.info("account-password-reset rid=%s", getattr(request.state, "request_id", None))
    return ResetPasswordResponse()
