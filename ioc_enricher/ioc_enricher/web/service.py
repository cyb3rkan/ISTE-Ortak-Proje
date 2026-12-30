"""
HTTP katmanının kullanabileceği, framework'ten bağımsız enrichment servisi.

``EnrichmentService``, :class:`ioc_enricher.IOCEnricher` çekirdeğini sarar ve
sadece DTO'lar aracılığıyla (iç dataclass'lar veya provider ham payload'ları
değil) dışarı sunar. FastAPI / Flask / aiohttp gibi herhangi bir web framework'üne
bağımlılığı yoktur — import edilmesi ucuz ve yan etkisiz olmalıdır; böylece
birim testleri ve gelecekteki HTTP rotaları aynı servisi güvenle kullanabilir.
"""
from __future__ import annotations

import dataclasses
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import AbstractSet, Any, Callable, Dict, List, Optional, Set, Tuple

from pydantic import ValidationError as SchemaValidationError

from ..core import analyzer as ai_layer
from ..core import completion
from ..enricher import _PROVIDER_NAMES, EntryBusyError, IOCEnricher, LookupNotAllowedError
from ..models.ioc import IOCType
from ..models.result import EnrichmentResult
from ..providers import base as provider_base
from ..providers.usage import UsageMeter
from ..reports.generator import ReportGenerator
from ..utils.config import Config
from ..utils.logger import get_logger, ioc_ref
from .audience import ANALYST, AUDIENCES, EVERYDAY, everyday_markdown, shape_for_audience
from .mappers import (
    ai_analysis_dto,
    comment_input,
    safe_provider_summary,
    sanitize_error_message,
    to_enrichment_dto,
    without_retry_times,
)
from .report_store import REPORT_SCHEMA_VERSION, ReportStore, ReportStoreError
from .schemas import (
    AIAnalysisDTO,
    BatchEnrichRequest,
    BatchEnrichResponse,
    CacheStatsDTO,
    EnrichmentDTO,
    EnrichRequest,
    ProviderStatusDTO,
    ProviderStatusResponse,
)

log = get_logger(__name__)

#: Upper bound for ``batch_concurrency`` (each item may run every provider).
_MAX_BATCH_CONCURRENCY = 16


# ---------------------------------------------------------------------------
# Public exception hierarchy
# ---------------------------------------------------------------------------

class WebAdapterError(Exception):
    """Tüm web-adapter istisnalarının ortak üst sınıfı."""


class ValidationError(WebAdapterError):
    """İş mantığı düzeyinde doğrulamayı geçen isteklere özel olmayan hata."""


class LookupQuotaExceededError(WebAdapterError):
    """A cached result was gone, and the IOC quota allows no new lookup."""


class LookupBusyError(WebAdapterError):
    """Another request is looking the same IOC up; try again shortly."""


class EnrichmentExecutionError(WebAdapterError):
    """Altdaki enrichment pipeline'ı beklenmedik şekilde başarısız olduğunda atılır."""


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------

class EnrichmentService:
    """
    Pydantic DTO'ları ile çekirdek motor arasında çeviri yapan ince orkestratör.

    Args:
        enricher:     Opsiyonel önceden oluşturulmuş :class:`IOCEnricher` (testlerin
                      ağa veya ortam değişkenlerine dokunmadan sahte bir örnek
                      enjekte etmesine izin verir).
        report_store: Opsiyonel :class:`ReportStore` örneği. Varsayılan olarak
                      dosya sistemi tabanlı bir store kullanılır: ``Config.REPORTS_DIR/web``.
    """

    def __init__(
        self,
        enricher: Optional[IOCEnricher] = None,
        report_store: Optional[ReportStore] = None,
        *,
        batch_deadline_seconds: Optional[float] = None,
        batch_concurrency: int = 1,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._enricher = enricher
        self._report_store = report_store
        # Total time budget for one batch request. ``None``/<=0 disables it
        # (historical behaviour, kept as the constructor default).
        self._batch_deadline_seconds = (
            batch_deadline_seconds
            if batch_deadline_seconds is not None and batch_deadline_seconds > 0
            else None
        )
        # IOCs of one batch enriched at once; 1 (the constructor default)
        # keeps the historical one-after-another order of execution.
        self._batch_concurrency = min(max(1, int(batch_concurrency)), _MAX_BATCH_CONCURRENCY)
        self._clock = clock

    # ------------------------------------------------------------------
    # Lazily-created dependencies
    # ------------------------------------------------------------------

    @property
    def enricher(self) -> IOCEnricher:
        if self._enricher is None:
            self._enricher = IOCEnricher(auto_ai=False)
        return self._enricher

    @property
    def report_store(self) -> ReportStore:
        if self._report_store is None:
            self._report_store = ReportStore()
        return self._report_store

    def cached_iocs(
        self, iocs: List[str], use_cache: bool, cache_namespace: Optional[str]
    ) -> Set[str]:
        """
        The values of *iocs* that this caller's own cache can serve without a
        full lookup. The HTTP layer charges no IOC units for them.
        """
        if not use_cache or not cache_namespace:
            return set()
        has_cached = getattr(self.enricher, "has_cached", None)
        if not callable(has_cached):
            return set()
        return {value for value in iocs if has_cached(value, cache_namespace)}

    # ------------------------------------------------------------------
    # Single-IOC enrichment
    # ------------------------------------------------------------------

    def enrich_single(
        self,
        request: EnrichRequest,
        credentials: Optional[Dict[str, str]] = None,
        cache_namespace: Optional[str] = None,
        owner: Optional[str] = None,
        audience: Optional[str] = None,
        allow_lookup: Optional[Callable[[], bool]] = None,
        usage: Optional[UsageMeter] = None,
    ) -> EnrichmentDTO:
        """
        Tek bir IOC'yi zenginleştirir ve web için güvenli bir DTO döner.

        *credentials*: kullanıcının kendi provider key'leri (yalnızca o
        provider'lar için sunucu key'inin yerine geçer); *cache_namespace*
        ile birlikte verilir, böylece sonuç yalnızca o kullanıcının
        cache'ine yazılır. *owner*: kaydedilen raporun sahibi (çağıranın
        kimliği); rapor yalnızca ona sunulur (bkz. :meth:`get_report`).
        *allow_lookup*: önbellekten sunulacağı varsayılan (kotadan düşülmemiş)
        IOC için kayıt kaybolmuşsa, tam sorgudan önce sorulur; False ise
        :class:`LookupQuotaExceededError`.
        *usage*: *credentials* ile gerçekten gönderilen istekleri sayar.
        """
        request_id = uuid.uuid4().hex

        # Only a caller with own keys or a private cache namespace changes the
        # call: the others (and enrichers that predate both) see the original
        # signature.
        own_keys: Dict[str, Any] = {}
        if credentials:
            own_keys["credentials"] = credentials
            if usage is not None:
                own_keys["usage"] = usage
        if cache_namespace:
            own_keys["cache_namespace"] = cache_namespace
        if allow_lookup is not None:
            own_keys["allow_lookup"] = allow_lookup
        use_cache = request.use_cache
        if not use_cache and cache_namespace:
            # "Fresh" still stores the result, so it can be completed later.
            use_cache = own_keys["refresh"] = True
        try:
            result = self.enricher.enrich(
                request.ioc,
                save_report=None,  # the web layer handles persistence
                use_cache=use_cache,
                **own_keys,
            )
        except EntryBusyError as exc:
            raise LookupBusyError(
                "Bu IOC başka bir istekte sorgulanıyor; birazdan tekrar deneyin."
            ) from exc
        except LookupNotAllowedError as exc:
            raise LookupQuotaExceededError("IOC kotası doldu; bu IOC sorgulanmadı.") from exc
        except ValueError as exc:
            # Çekirdek validator'dan gelen doğrulama hatası.
            raise ValidationError(sanitize_error_message(str(exc)) or "Geçersiz IOC.") from exc
        except Exception as exc:  # noqa: BLE001
            log.warning("enrich_single failed for request_id=%s", request_id)
            raise EnrichmentExecutionError(
                sanitize_error_message(str(exc)) or "Zenginleştirme başarısız oldu."
            ) from exc

        # Optional ioc_type cross-check ("auto" disables the check).
        self._check_expected_ioc_type(request.ioc_type, result.ioc_type)

        # Optional report persistence via the web-side store (NOT the core
        # one — we want UUID-keyed filenames, not IOC-derived ones).
        report_id: Optional[str] = None
        if request.save_report_format is not None:
            report_id = self._persist_report(
                result_dto_source=result,
                fmt=request.save_report_format,
                request_id=request_id,
                owner=owner,
                audience=audience,
            )

        return to_enrichment_dto(result, report_id=report_id, request_id=request_id)

    # ------------------------------------------------------------------
    # Batch enrichment
    # ------------------------------------------------------------------

    def enrich_batch(
        self,
        request: BatchEnrichRequest,
        credentials: Optional[Dict[str, str]] = None,
        cache_namespace: Optional[str] = None,
        owner: Optional[str] = None,
        audience: Optional[str] = None,
        cached: AbstractSet[str] = frozenset(),
        allow_lookup: Optional[Callable[[], bool]] = None,
        usage: Optional[UsageMeter] = None,
    ) -> BatchEnrichResponse:
        """
        Enrich up to 50 IOCs. Partial failures are reported per-item; the
        overall response is always returned.

        When a batch deadline is configured, no new IOC is *started* once the
        budget is spent; the remaining IOCs are reported in ``errors`` with
        ``error_type="deadline_exceeded"``. An IOC already in flight is not
        interrupted; its provider phase is bounded by ``IOC_DEADLINE_SECONDS``,
        so the worst case is the budget plus one IOC's deadline (and its
        optional AI step).

        *cached* names the IOCs the caller was not charged for
        (:meth:`cached_iocs`); *allow_lookup* is asked before one of them
        needs a full lookup after all.

        Up to ``batch_concurrency`` items run at once; results and errors
        keep the request order.
        """
        deadline = (
            self._clock() + self._batch_deadline_seconds
            if self._batch_deadline_seconds is not None
            else None
        )
        # Deduplicate while preserving order. Schema-level validation has
        # already trimmed/normalised the strings. The same list is what the
        # HTTP layer charges against the IOC rate limit / daily quota.
        unique: List[str] = request.unique_iocs()
        duplicates_removed = len(request.iocs) - len(unique)

        def run(value: str) -> Tuple[Optional[EnrichmentDTO], Optional[Dict[str, Any]]]:
            """One item: its DTO, or its error entry. Never raises."""
            # Checked when the item *starts*: once the budget is spent no new
            # IOC is started, whichever worker picks it up.
            if deadline is not None and self._clock() >= deadline:
                return None, {
                    "ioc": value,
                    "error_type": "deadline_exceeded",
                    "message": "Batch süre bütçesi aşıldı; bu IOC işlenmedi.",
                }
            try:
                sub_req = EnrichRequest(
                    ioc=value,
                    ioc_type=request.ioc_type,
                    use_cache=request.use_cache,
                    save_report_format=request.save_report_format,
                )
                return self.enrich_single(
                    sub_req, credentials=credentials, cache_namespace=cache_namespace,
                    owner=owner, audience=audience,
                    **({"allow_lookup": allow_lookup} if value in cached else {}),
                    **({} if usage is None else {"usage": usage}),
                ), None
            except LookupBusyError as exc:
                return None, {"ioc": value, "error_type": "busy", "message": str(exc)}
            except LookupQuotaExceededError as exc:
                return None, {
                    "ioc": value, "error_type": "quota_exceeded", "message": str(exc),
                }
            except ValidationError as exc:
                return None, {
                    "ioc": value,
                    "error_type": "validation_error",
                    "message": sanitize_error_message(str(exc)) or "Geçersiz IOC.",
                }
            except EnrichmentExecutionError as exc:
                return None, {
                    "ioc": value,
                    "error_type": "execution_error",
                    "message": sanitize_error_message(str(exc)) or "Zenginleştirme başarısız oldu.",
                }
            except Exception as exc:  # noqa: BLE001
                # Defensive: never let one bad IOC nuke the whole batch.
                log.warning("Unexpected batch error for %s (%s)", ioc_ref(value), type(exc).__name__)
                return None, {
                    "ioc": value,
                    "error_type": "unknown_error",
                    "message": sanitize_error_message(str(exc)) or "Beklenmeyen bir hata.",
                }

        workers = min(self._batch_concurrency, len(unique))
        if workers > 1:
            _ = self.enricher  # create the lazy enricher once, not per worker
            # pool.map keeps the request order, whatever finishes first.
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ioc-batch") as pool:
                outcomes = list(pool.map(run, unique))
        else:
            outcomes = [run(value) for value in unique]

        results: List[EnrichmentDTO] = [dto for dto, _err in outcomes if dto is not None]
        errors: List[Dict[str, Any]] = [err for _dto, err in outcomes if err is not None]
        deadline_exceeded = sum(1 for e in errors if e["error_type"] == "deadline_exceeded")

        summary = {
            "total": len(request.iocs),
            "unique": len(unique),
            "success": len(results),
            "failed": len(errors),
            "duplicates_removed": duplicates_removed,
            "deadline_exceeded": deadline_exceeded,
            "completion": self._completion_summary(results, credentials),
        }
        if deadline_exceeded:
            log.warning(
                "batch deadline exceeded: %d of %d IOC(s) skipped",
                deadline_exceeded,
                len(unique),
            )
        return BatchEnrichResponse(results=results, errors=errors, summary=summary)

    def _completion_summary(
        self, results: List[EnrichmentDTO], credentials: Optional[Dict[str, str]]
    ) -> Dict[str, Optional[int]]:
        pace = getattr(self.enricher, "completion_pace", None)
        size, wait = pace(credentials) if callable(pace) else (
            IOCEnricher.DEFAULT_COMPLETION_BATCH, 0.0
        )
        return completion.summarise([dto.completion for dto in results], size, wait)

    # ------------------------------------------------------------------
    # Provider / cache introspection
    # ------------------------------------------------------------------

    def get_provider_status(self) -> ProviderStatusResponse:
        """Provider durumu — API anahtarları veya sırlar asla döndürülmez."""
        try:
            active = self.enricher.provider_status()
        except Exception as exc:  # noqa: BLE001
            log.warning("provider_status failed (%s)", type(exc).__name__)
            active = {}

        cfg_status: Dict[str, bool] = {}
        try:
            cfg_status = dict(Config.provider_status())
        except Exception as exc:  # noqa: BLE001
            log.warning("Config.provider_status failed (%s)", type(exc).__name__)

        providers: List[ProviderStatusDTO] = []
        for name, configured in cfg_status.items():
            enabled = name in active
            providers.append(
                ProviderStatusDTO(
                    name=name,
                    enabled=enabled,
                    configured=bool(configured),
                    status=(
                        "active" if enabled
                        else "configured" if configured
                        else "disabled"
                    ),
                    last_error=None,
                    requests_per_minute=(
                        provider_base._default_limiter.requests_per_minute(name)
                        if name in _PROVIDER_NAMES.values() else None
                    ),
                )
            )

        ai_enabled = False
        try:
            ai_enabled = bool(getattr(self.enricher, "_ai", None) and self.enricher._ai.enabled)
        except Exception:  # noqa: BLE001
            ai_enabled = False

        return ProviderStatusResponse(providers=providers, ai_enabled=ai_enabled)

    def get_cache_stats(self) -> CacheStatsDTO:
        """Önbellek istatistiklerini döner; hiçbir IOC değeri açığa çıkarılmaz."""
        try:
            stats = self.enricher._cache.stats()
        except Exception as exc:  # noqa: BLE001
            log.warning("cache stats failed (%s)", type(exc).__name__)
            return CacheStatsDTO(entries=0)

        entries = int(stats.get("entry_count", 0) or 0)
        size_kb = stats.get("total_size_kb")
        size_bytes: Optional[int] = (
            int(round(float(size_kb) * 1024)) if size_kb is not None else None
        )
        ttl_hours = stats.get("ttl_hours")
        return CacheStatsDTO(
            entries=entries,
            size_bytes=size_bytes,
            ttl_hours=float(ttl_hours) if ttl_hours is not None else None,
        )

    def clear_cache(self) -> Dict[str, Any]:
        """
        Disk üzerindeki enrichment önbelleğini temizler.

        Not: Bu PR'de bir authentication katmanı yoktur. Bu metodu expose eden
        gelecekteki HTTP rota kesinlikle admin yetkisi gerektirmelidir.
        """
        try:
            removed = self.enricher._cache.clear()
            return {"cleared": True, "removed_entries": int(removed or 0)}
        except Exception as exc:  # noqa: BLE001
            log.warning("clear_cache failed (%s)", type(exc).__name__)
            return {
                "cleared": False,
                "removed_entries": 0,
                "error": sanitize_error_message(str(exc)) or "Önbellek temizleme başarısız oldu",
            }

    def get_report(
        self, report_id: str, owner: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Daha önce kaydedilmiş bir raporu döner veya None.

        A report is served only to its *owner*: one saved with an owner is
        None for everyone else, and one saved without an owner (including
        every report from before ownership) is None for any owner — so the
        HTTP layer, which always names the caller, never serves it.

        Stored reports are validated again before they leave the service: the
        envelope must carry the current ``schema``, JSON content must match
        the API's ``EnrichmentDTO`` and passes the provider / meta allow-lists,
        and only allow-listed metadata is returned. A report from before this
        policy, or one that fails the checks, is not served.
        """
        try:
            stored = self.report_store.get_report(report_id)
        except ReportStoreError as exc:
            raise ValidationError(str(exc)) from exc
        if stored is None or _report_owner(stored) != owner:
            return None
        return _servable_report(report_id, stored)

    # ------------------------------------------------------------------
    # AI comment on a saved report
    # ------------------------------------------------------------------

    def write_ai_comment(self, content: Dict[str, Any]) -> AIAnalysisDTO:
        """
        Ask the AI layer about the *content* of a servable JSON report. Only
        what the report holds is used: no provider is asked and its score and
        level stay as they are. Raises ``core.analyzer.AICommentError``.
        """
        dto = EnrichmentDTO.model_validate(content)
        ioc_type, results, risk = comment_input(dto)
        analysis = self.enricher.ai.comment(dto.ioc, ioc_type, results, risk)
        try:
            return ai_analysis_dto(analysis)
        except Exception as exc:  # noqa: BLE001 — the call was made and paid for
            log.warning("AI comment not usable (%s).", type(exc).__name__)
            trail = analysis.audit_trail
            raise ai_layer.AICommentError(
                "bad_answer", answered=True,
                prompt_tokens=trail.prompt_tokens if trail else 0,
                completion_tokens=trail.completion_tokens if trail else 0,
            ) from None

    def save_ai_comment(self, report_id: str, comment: AIAnalysisDTO) -> bool:
        """Keep *comment* in the report; ``False`` when it could not be saved."""
        try:
            return self.report_store.update_json_report(
                report_id, {"ai_analysis": comment.model_dump(mode="json")}
            )
        except ReportStoreError as exc:
            log.warning("AI comment not saved: %s", exc)
            return False

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _check_expected_ioc_type(expected: Optional[str], detected: IOCType) -> None:
        """
        Çağıran taraf ``ioc_type``'ı belirli bir değere sabitlediyse ("auto" dışında),
        tespit edilen tipin uyumlu olduğunu doğrular. Uyumsuzluk, istemci tarafı
        doğrulama hatasıdır.
        """
        if not expected or expected == "auto":
            return

        # The external "hash" umbrella maps to the three internal hash types.
        if expected == "hash":
            if detected not in IOCType.hash_types():
                raise ValidationError(
                    f"ioc_type=hash but detected type is '{detected.value}'"
                )
            return

        if expected != detected.value:
            raise ValidationError(
                f"ioc_type={expected!r} does not match detected "
                f"type {detected.value!r}"
            )

    def _persist_report(
        self,
        result_dto_source: Any,
        fmt: str,
        request_id: str,
        owner: Optional[str] = None,
        audience: Optional[str] = None,
    ) -> Optional[str]:
        """
        Raporu istenen formatta oluşturur ve store'a iletir.

        Kalıcılık başarısız olursa enrichment yanıtını bozmamalıdır — sadece
        ``report_id`` None döner ve çağıran taraf daha sonra yeniden deneyebilir.
        """
        # Callers without a view (CLI paths, older clients) get the full report.
        saved_for = audience if audience in AUDIENCES else ANALYST
        try:
            reporter = ReportGenerator()
            if fmt == "json":
                # The same allow-listed view the API returns — never the raw
                # provider data — so consumers can parse it back.
                content: Any = without_retry_times(to_enrichment_dto(
                    result_dto_source, request_id=request_id
                )).model_dump(mode="json")
            elif fmt == "markdown" and saved_for == EVERYDAY:
                # Markdown cannot be filtered when read: a plain account's
                # report is written plain.
                content = everyday_markdown(shape_for_audience(
                    to_enrichment_dto(result_dto_source, request_id=request_id), EVERYDAY,
                ))
            elif fmt == "markdown":
                content = reporter.to_markdown(_web_safe(result_dto_source))
            else:  # pragma: no cover - schema validator forbids other values
                return None
            metadata = {
                "request_id": request_id,
                "ioc_type": result_dto_source.ioc_type.value,
                # The view the report was made for (see web.audience).
                "audience": saved_for,
            }
            if owner is not None:
                # Stored, never served (not in _REPORT_METADATA_KEYS).
                metadata[_REPORT_OWNER_KEY] = owner
            return self.report_store.save_report(
                content=content, format=fmt, metadata=metadata
            )
        except ReportStoreError as exc:
            log.warning("Report persistence failed: %s", exc)
            return None
        except Exception as exc:  # noqa: BLE001
            log.warning("Unexpected report-persistence error (%s)", type(exc).__name__)
            return None


# ---------------------------------------------------------------------------
# Report content policy
# ---------------------------------------------------------------------------

# What a served report may carry besides its content.
_REPORT_METADATA_KEYS = frozenset({"request_id", "ioc_type", "audience"})
# Metadata key naming the principal a report belongs to.
_REPORT_OWNER_KEY = "owner"
# The ``meta`` keys ``to_enrichment_dto`` writes.
_REPORT_DTO_META_KEYS = frozenset({"from_cache", "execution_time_ms", "timestamp", "request_id"})


def _web_safe(result: EnrichmentResult) -> EnrichmentResult:
    """
    *result* with provider data cut down to the API allow-list and provider
    errors sanitised, for rendering a report: a report never carries more
    provider detail than the API response.
    """
    safe = {
        name: dataclasses.replace(
            pr,
            data=safe_provider_summary(pr.provider or name, pr.data or {}) or None,
            error=sanitize_error_message(pr.error) if pr.error else None,
        )
        for name, pr in result.provider_results.items()
    }
    return dataclasses.replace(result, provider_results=safe)


def _report_owner(stored: Dict[str, Any]) -> Optional[str]:
    """The owner recorded with a stored report, or None when it has none."""
    metadata = stored.get("metadata")
    owner = metadata.get(_REPORT_OWNER_KEY) if isinstance(metadata, dict) else None
    return owner if isinstance(owner, str) and owner else None


def _servable_report(report_id: str, stored: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The stored report re-validated for output, or None when it is not servable."""
    if stored.get("schema") != REPORT_SCHEMA_VERSION:
        log.warning("Report %s… predates the current report policy; not served.", report_id[:8])
        return None
    fmt = stored.get("format")
    content = stored.get("content")
    if fmt == "json":
        try:
            dto = EnrichmentDTO.model_validate(content)
        except SchemaValidationError:
            log.warning("Report %s… does not match the report schema; not served.", report_id[:8])
            return None
        for provider in dto.providers:
            provider.data_summary = safe_provider_summary(provider.name, provider.data_summary)
            provider.error = sanitize_error_message(provider.error) if provider.error else None
        dto.meta = {k: v for k, v in dto.meta.items() if k in _REPORT_DTO_META_KEYS}
        content = dto.model_dump(mode="json")
    elif fmt != "markdown" or not isinstance(content, str):
        log.warning("Report %s… has an unexpected format; not served.", report_id[:8])
        return None
    metadata = stored.get("metadata")
    return {
        "report_id": report_id,
        "format": fmt,
        "created_at": stored.get("created_at"),
        "metadata": {
            k: v for k, v in (metadata if isinstance(metadata, dict) else {}).items()
            if k in _REPORT_METADATA_KEYS
        },
        "content": content,
    }
