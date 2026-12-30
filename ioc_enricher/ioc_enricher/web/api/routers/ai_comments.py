"""
Düğmeyle istenen yapay zekâ yorumu.

- ``POST /reports/{id}/ai-comment`` — kullanıcının kendi kayıtlı JSON raporu
  için yorum üretir ve rapora kaydeder; kayıtlı yorum varsa onu döner.
- ``GET  /me/ai-quota``             — bugünkü kalan hak.
- ``GET  /admin/ai``                — durum, bugünkü toplam ve limitler (yalnızca system).
- ``PUT  /admin/settings/ai``       — açma / kapama ve limitler (yalnızca system).

Yorum yalnızca rapordaki veriden yazılır: provider'lara istek atılmaz, skor ve
seviye değişmez. Her hatada rapordaki kural tabanlı yorum yerinde kalır. Groq
key'i hiçbir yanıtta, logda veya denetim kaydında yer almaz; durum uçları
Groq'a istek atmaz.
"""
from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Any, Dict, Literal, Optional, Tuple, Union

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from ....core import analyzer as ai_layer
from ....utils.config import Config
from ....web.audience import audience_for, report_for_audience, shape_for_audience
from ....web.schemas import AIAnalysisDTO, EnrichmentDTO
from ....web.service import EnrichmentService
from ....web.service import ValidationError as AdapterValidationError
from ....web.settings import WebSettings
from ..deps import get_enrichment_service, get_settings
from ..errors import _problem_response
from ..middleware.rate_limit import charge_ai_comment
from ..security.account_store import AccountStoreUnavailable
from ..security.ai_usage import (
    SERVER_DAILY_MAX,
    USER_DAILY_MAX,
    AiQuota,
    AiUsageStore,
    CallResult,
    LimitOrderError,
    Reservation,
)
from ..security.auth import Principal, StoredAccountRequiredError
from ..security.user_auth import (
    AuthenticatedUser,
    account_store,
    refuse_admin_analysis,
    require_user,
    user_subject,
)
from .admin_audit import _invalid
from .admin_users import _entry, _store, _system_actor, _unavailable, _utc
from .reports import _UUID_PATTERN

log = logging.getLogger("ioc_enricher.web.ai")

router = APIRouter()

_CONNECT_SECONDS = 10
#: Requests that may wait for the same report's comment (each one occupies a
#: server thread); the next one is told at once that it is being written.
_MAX_WAITERS = 4
_IN_PROGRESS_RETRY_SECONDS = 5


def _call_seconds() -> int:
    """The connect and read timeout of one AI call together."""
    return _CONNECT_SECONDS + Config.GROQ_TIMEOUT_SECONDS


def _wait_seconds() -> float:
    """How long a second request waits for the first: a little longer than
    the call may take."""
    return _call_seconds() + 5.0


def ai_usage(request: Request) -> AiUsageStore:
    # A read timeout bounds each read, not the whole answer: leave much room
    # before a running call is taken for an abandoned one.
    return AiUsageStore(_store(request), stale_seconds=max(600, 5 * _call_seconds()))


def ai_switched_on(request: Request) -> bool:
    """The system administrator's switch, for the status routes. True when it
    cannot be read: the key and the environment decide then."""
    if account_store(request) is None:
        return True
    try:
        return ai_usage(request).settings().enabled
    except AccountStoreUnavailable:
        return True


# ---------------------------------------------------------------------------
# Responses
# ---------------------------------------------------------------------------

class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AiQuotaView(_Strict):
    limit: int
    used: int
    remaining: int
    resets_at: str


class AiQuotaStatus(_Strict):
    # The AI layer can be asked at all (key, environment and the switch).
    available: bool
    quota: AiQuotaView


class AiComment(_Strict):
    report_id: str
    ai_analysis: AIAnalysisDTO
    # A comment saved earlier (or by a request running at the same time).
    reused: bool
    # False: written, but it could not be stored in the report.
    saved: bool
    quota: AiQuotaView


class AiLastCall(_Strict):
    result: CallResult
    at: str


class AiToday(_Strict):
    comments: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


class AiLimits(_Strict):
    user_daily: int
    server_daily: int


class AiStatus(_Strict):
    key_configured: bool
    enabled: bool
    available: bool
    model: str
    last_call: Optional[AiLastCall]
    today: AiToday
    limits: AiLimits
    resets_at: str


class AiSettingsUpdate(_Strict):
    enabled: Optional[StrictBool] = None
    user_daily_limit: Optional[StrictInt] = Field(None, ge=1, le=USER_DAILY_MAX)
    server_daily_limit: Optional[StrictInt] = Field(None, ge=1, le=SERVER_DAILY_MAX)


def _view(quota: AiQuota) -> AiQuotaView:
    return AiQuotaView(
        limit=quota.limit, used=quota.used, remaining=quota.remaining,
        resets_at=_utc(quota.resets_at),
    )


# ---------------------------------------------------------------------------
# Failures: (status, title, detail)
# ---------------------------------------------------------------------------

_KEPT = " Kural tabanlı yorum raporda duruyor."
_FAILURES: Dict[str, Tuple[int, str, str]] = {
    "ai-user-limit": (429, "Günlük yorum hakkı doldu", "Bugünkü yapay zekâ yorumu hakkınız doldu."),
    "ai-server-limit": (
        429, "Sunucunun günlük yorum hakkı doldu",
        "Sunucunun bugünkü yapay zekâ yorumu hakkı doldu; sizin hakkınız azalmadı."),
    "ai-disabled": (503, "Yapay zekâ kapalı", "Yapay zekâ yorumu şu anda kapalı."),
    "ai-provider-rate-limited": (
        503, "Yapay zekâ servisinin limiti dolu",
        "Yapay zekâ servisinin limiti dolu; biraz sonra yeniden deneyin. Hakkınız azalmadı."),
    "ai-key-invalid": (
        503, "Yapay zekâ servisi sunucuyu kabul etmedi",
        "Sunucunun yapay zekâ key'i geçersiz veya yetkisiz; Sistem Yöneticisine bildirin. "
        "Hakkınız azalmadı."),
    "ai-unreachable": (
        503, "Yapay zekâ servisine ulaşılamıyor",
        "Yapay zekâ servisine ulaşılamadı; biraz sonra yeniden deneyin. Hakkınız azalmadı."),
    "ai-answer-invalid": (
        502, "Yapay zekâ yanıtı kullanılamadı",
        "Yapay zekâ servisinin yanıtı kullanılamadı; yeniden deneyin. Hakkınız azalmadı."),
    "ai-in-progress": (
        409, "Yorum hazırlanıyor", "Bu rapor için bir yorum hazırlanıyor; biraz sonra yeniden deneyin."),
    "ai-report-format": (
        409, "Rapor biçimi uygun değil", "Yapay zekâ yorumu yalnızca JSON olarak kaydedilen raporlara eklenir."),
    "ai-insufficient-data": (
        409, "Yorumlanacak veri yok", "Raporda yorumlanacak provider verisi yok."),
}
#: The service answered and was paid, but the answer could not be used.
_SPENT_DETAIL = (
    "Yapay zekâ servisi yanıt verdi ama yanıtı kullanılamadı. Bu deneme günlük "
    "yorum haklarınızdan birini kullandı."
)
#: Groq refused the request for its size: the same report never fits.
_TOO_LARGE_DETAIL = (
    "Bu rapor yapay zekâ servisinin tek istekte kabul ettiği boyutu aşıyor; "
    "yeniden denemek sonucu değiştirmez. Hakkınız azalmadı."
)
_FROM_REFUSAL = {
    "disabled": "ai-disabled", "user_limit": "ai-user-limit",
    "server_limit": "ai-server-limit", "in_progress": "ai-in-progress",
}
_FROM_FAILURE: Dict[str, str] = {
    "rate_limited": "ai-provider-rate-limited", "key_rejected": "ai-key-invalid",
    "unreachable": "ai-unreachable", "bad_answer": "ai-answer-invalid",
}


@dataclass(frozen=True)
class _Failed:
    problem: str
    retry_after: Optional[int] = None
    spent: bool = False  # it cost a daily right
    too_large: bool = False


@dataclass(frozen=True)
class _Written:
    comment: AIAnalysisDTO
    saved: bool
    reused: bool = False


_Outcome = Union[_Written, _Failed]


class CommentFlights:
    """The comments this process is writing, so a request for the same report
    waits for the running one and gets its outcome, good or bad."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._running: Dict[str, list] = {}

    def join(self, report_id: str) -> Tuple[Optional[Future], bool]:
        """``(future, True)`` for the one who writes, ``(future, False)`` for
        one who may wait, ``(None, False)`` when too many already wait."""
        with self._lock:
            flight = self._running.get(report_id)
            if flight is None:
                future: Future = Future()
                self._running[report_id] = [future, 0]
                return future, True
            if flight[1] >= _MAX_WAITERS:
                return None, False
            flight[1] += 1
            return flight[0], False

    def land(self, report_id: str, outcome: _Outcome) -> None:
        with self._lock:
            flight = self._running.pop(report_id, None)
        if flight is not None:
            flight[0].set_result(outcome)

    def waiting(self, report_id: str) -> int:
        with self._lock:
            flight = self._running.get(report_id)
            return flight[1] if flight else 0


# ---------------------------------------------------------------------------
# The comment
# ---------------------------------------------------------------------------

def _member(
    request: Request, settings: WebSettings = Depends(get_settings)
) -> AuthenticatedUser:
    """A signed-in stored account that may analyse."""
    if not settings.user_auth_enabled:
        raise HTTPException(status_code=404, detail="Bulunamadı")
    user = require_user(request, settings)
    refuse_admin_analysis(user)
    if user.account_id is None:
        raise StoredAccountRequiredError("Yapay zekâ yorumu yalnızca kayıtlı hesaplara açıktır.")
    return user


def _audience(user: AuthenticatedUser) -> str:
    return audience_for(Principal(auth_type="user", scope=user.role, subject=user_subject(user)))


def _load(service: EnrichmentService, report_id: str, user: AuthenticatedUser) -> Dict[str, Any]:
    """The full saved report, under the access rule of ``GET /reports/{id}``."""
    try:
        report = service.get_report(report_id, owner=user_subject(user))
    except AdapterValidationError:
        report = None
    if report is None or report_for_audience(report, _audience(user)) is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


def _saved_comment(report: Dict[str, Any]) -> Optional[AIAnalysisDTO]:
    if report.get("format") != "json":
        return None
    analysis = (report.get("content") or {}).get("ai_analysis") or {}
    return AIAnalysisDTO.model_validate(analysis) if analysis.get("source") == "ai" else None


def _shaped(report: Dict[str, Any], comment: AIAnalysisDTO, user: AuthenticatedUser) -> AIAnalysisDTO:
    """*comment* with the detail the report's owner may see."""
    dto = EnrichmentDTO.model_validate(report["content"]).model_copy(update={"ai_analysis": comment})
    return shape_for_audience(dto, _audience(user)).ai_analysis  # type: ignore[return-value]


def _midnight(quota: AiQuota) -> int:
    return max(1, int(quota.resets_at - time.time()))


def _write(
    service: EnrichmentService, usage: AiUsageStore, report_id: str, user: AuthenticatedUser
) -> _Outcome:
    """Reserve a right, call the AI layer once and save what it wrote."""
    # Another request may have finished between our first look and now.
    report = _load(service, report_id, user)
    earlier = _saved_comment(report)
    if earlier is not None:
        return _Written(earlier, saved=True, reused=True)
    if not service.get_provider_status().ai_enabled:
        return _Failed("ai-disabled")
    reservation = usage.reserve(report_id, user.account_id)  # type: ignore[arg-type]
    if not isinstance(reservation, Reservation):
        if reservation == "not_allowed":  # changed since the request came in
            raise HTTPException(status_code=403, detail="Bu hesap yapay zekâ yorumu isteyemez.")
        return _Failed(
            _FROM_REFUSAL[reservation],
            _IN_PROGRESS_RETRY_SECONDS if reservation == "in_progress" else None,
        )

    result: CallResult = "bad_answer"
    prompt_tokens = completion_tokens = 0
    retry_after: Optional[float] = None
    spent = too_large = False
    comment: Optional[AIAnalysisDTO] = None
    try:
        comment = service.write_ai_comment(report["content"])
        trail = comment.audit_trail or {}
        prompt_tokens = int(trail.get("prompt_tokens") or 0)
        completion_tokens = int(trail.get("completion_tokens") or 0)
        result = "ok"
    except ai_layer.AICommentError as exc:
        result, retry_after = exc.failure, exc.retry_after  # type: ignore[assignment]
        prompt_tokens, completion_tokens, spent = (
            exc.prompt_tokens, exc.completion_tokens, exc.answered)
        too_large = exc.too_large
    except Exception as exc:  # noqa: BLE001 — our own error, before the call
        log.warning("ai-comment-error user_id=%s error=%s", user.account_id, type(exc).__name__)
    # Saved before the reservation ends: whoever comes next finds it.
    saved = comment is not None and service.save_ai_comment(report_id, comment)
    try:
        usage.finish(
            reservation, result, spent=spent,
            prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
        )
    except AccountStoreUnavailable:
        # The reservation stays until it is swept, which gives the right back.
        log.warning("ai-comment-usage-not-recorded user_id=%s", user.account_id)
    log.info("ai-comment user_id=%s result=%s saved=%s", user.account_id, result, saved)
    if comment is None:
        return _Failed(
            _FROM_FAILURE[result], None if retry_after is None else max(1, int(retry_after)),
            spent=spent, too_large=too_large,
        )
    return _Written(comment, saved=saved)


def _failure(
    request: Request, usage: AiUsageStore, user: AuthenticatedUser, failed: _Failed
) -> JSONResponse:
    status, title, detail = _FAILURES[failed.problem]
    if failed.spent:
        detail = _SPENT_DETAIL
    elif failed.too_large:
        detail = _TOO_LARGE_DETAIL
    quota = usage.quota(user.account_id)  # type: ignore[arg-type]
    retry_after = failed.retry_after
    if status == 429:
        retry_after = _midnight(quota)
    extra: Dict[str, Any] = {"quota": _view(quota).model_dump()}
    if retry_after is not None:
        extra["retry_after_seconds"] = retry_after
    response = _problem_response(
        request=request, status_code=status, title=title, detail=detail + _KEPT,
        err_type=failed.problem, extra=extra,
    )
    if retry_after is not None:
        response.headers["Retry-After"] = str(retry_after)
    return response


@router.post(
    "/reports/{report_id}/ai-comment", response_model=AiComment, tags=["reports"],
    summary="Rapor için yapay zekâ yorumu üret",
)
def write_comment(
    request: Request,
    report_id: str = Path(..., pattern=_UUID_PATTERN),
    user: AuthenticatedUser = Depends(_member),
    service: EnrichmentService = Depends(get_enrichment_service),
) -> Union[AiComment, JSONResponse]:
    refused = charge_ai_comment(request, user.account_id)  # type: ignore[arg-type]
    if refused is not None:
        return refused
    report_id = report_id.lower()
    usage = ai_usage(request)
    try:
        report = _load(service, report_id, user)
        outcome = _outcome(request, service, usage, report_id, report, user)
        if isinstance(outcome, _Failed):
            return _failure(request, usage, user, outcome)
        quota = usage.quota(user.account_id)  # type: ignore[arg-type]
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AiComment(
        report_id=report_id, ai_analysis=_shaped(report, outcome.comment, user),
        reused=outcome.reused, saved=outcome.saved, quota=_view(quota),
    )


def _outcome(
    request: Request, service: EnrichmentService, usage: AiUsageStore, report_id: str,
    report: Dict[str, Any], user: AuthenticatedUser,
) -> _Outcome:
    saved = _saved_comment(report)
    if saved is not None:
        return _Written(saved, saved=True, reused=True)
    if report.get("format") != "json":
        return _Failed("ai-report-format")
    risk = report["content"].get("risk") or {}
    if risk.get("evidence_status") == "insufficient_data" or not any(
        p.get("data_summary") for p in report["content"].get("providers") or []
    ):
        return _Failed("ai-insufficient-data")

    flights: CommentFlights = request.app.state.ai_comment_flights
    flight, first = flights.join(report_id)
    busy = _Failed("ai-in-progress", _IN_PROGRESS_RETRY_SECONDS)
    if flight is None:
        return busy
    if not first:
        try:  # no lock and no transaction is held while waiting
            outcome = flight.result(timeout=_wait_seconds())
        except FutureTimeout:
            return busy
        if isinstance(outcome, _Written):
            return _Written(outcome.comment, saved=outcome.saved, reused=True)
        return outcome
    outcome = busy  # what the others hear if this request ends in an exception
    try:
        outcome = _write(service, usage, report_id, user)
    finally:
        flights.land(report_id, outcome)
    return outcome


@router.get("/me/ai-quota", response_model=AiQuotaStatus, tags=["me"], summary="Kalan yorum hakkım")
def read_quota(
    request: Request,
    user: AuthenticatedUser = Depends(_member),
    service: EnrichmentService = Depends(get_enrichment_service),
) -> AiQuotaStatus:
    try:
        quota = ai_usage(request).quota(user.account_id)  # type: ignore[arg-type]
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AiQuotaStatus(
        available=service.get_provider_status().ai_enabled and quota.enabled, quota=_view(quota)
    )


# ---------------------------------------------------------------------------
# System administrator
# ---------------------------------------------------------------------------

def _status(request: Request, service: EnrichmentService) -> AiStatus:
    try:
        state = ai_usage(request).overview()
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    return AiStatus(
        key_configured=bool(Config.GROQ_API_KEY),
        enabled=state.settings.enabled,
        available=service.get_provider_status().ai_enabled and state.settings.enabled,
        model=Config.GROQ_MODEL,
        last_call=None if state.last_result is None else AiLastCall(
            result=state.last_result, at=_utc(state.last_at),  # type: ignore[arg-type]
        ),
        today=AiToday(
            comments=state.comments, prompt_tokens=state.prompt_tokens,
            completion_tokens=state.completion_tokens,
            total_tokens=state.prompt_tokens + state.completion_tokens,
        ),
        limits=AiLimits(
            user_daily=state.settings.user_daily, server_daily=state.settings.server_daily
        ),
        resets_at=_utc(state.resets_at),
    )


@router.get("/admin/ai", response_model=AiStatus, tags=["admin"], summary="Yapay zekâ durumu")
def ai_status(
    request: Request,
    _actor: AuthenticatedUser = Depends(_system_actor),
    service: EnrichmentService = Depends(get_enrichment_service),
) -> AiStatus:
    return _status(request, service)


@router.put(
    "/admin/settings/ai", response_model=AiStatus, tags=["admin"],
    summary="Yapay zekâyı aç / kapat, limitleri değiştir",
)
def set_ai(
    payload: AiSettingsUpdate,
    request: Request,
    actor: AuthenticatedUser = Depends(_system_actor),
    service: EnrichmentService = Depends(get_enrichment_service),
) -> AiStatus:
    try:
        changed = ai_usage(request).update(
            enabled=payload.enabled, user_daily=payload.user_daily_limit,
            server_daily=payload.server_daily_limit, audit=_entry(actor, "ai-settings", None),
        )
    except LimitOrderError as exc:
        raise _invalid(
            "user_daily_limit", "Kullanıcı limiti sunucu limitinden büyük olamaz.", "body"
        ) from exc
    except AccountStoreUnavailable as exc:
        raise _unavailable(exc) from exc
    if changed:
        log.info(
            "admin-setting-change rid=%s actor=%s ai-settings",
            getattr(request.state, "request_id", None), actor.username,
        )
    return _status(request, service)
