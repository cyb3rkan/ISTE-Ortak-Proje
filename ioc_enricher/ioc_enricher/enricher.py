"""
Main IOC enrichment pipeline orchestrator.

This is the single public entry-point for the enrichment engine.
It wires together validation → cache → providers → scoring → MITRE → AI → report.

Usage:
    from ioc_enricher import IOCEnricher

    enricher = IOCEnricher()
    result = enricher.enrich("8.8.8.8")
    print(result.risk_score.score)
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Callable, Dict, Iterator, List, Mapping, Optional, Tuple

from .core.validator import IOCValidator, sanitize_ioc
from .core import completion
from .core.aggregator import ProviderAggregator
from .core.scoring import RiskScorer
from .core.analyzer import AIAnalyzer
from .mitre.mapper import MITREMapper
from .models import IOC, IOCType, EnrichmentResult, ProviderResult
from .providers import base as provider_base
from .providers import (
    VirusTotalProvider,
    AbuseIPDBProvider,
    ShodanProvider,
    OTXProvider,
    CrowdSecProvider,
    ZeroBounceProvider,
)
from .providers.usage import UsageMeter
from .reports.generator import ReportGenerator
from .utils.cache import Cache
from .utils.config import Config
from .utils.keyed_lock import KeyedLocks
from .utils.logger import get_logger, ioc_ref
from .utils.rate_limiter import credential_id

log = get_logger(__name__)


_PROVIDER_IDS = frozenset(
    {"virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"}
)


#: Display names for user-facing messages, by provider id.
_PROVIDER_NAMES = {
    "virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "shodan": "Shodan",
    "otx": "AlienVault OTX", "crowdsec": "CrowdSec", "zerobounce": "ZeroBounce",
}


class NoUsableProviderKeyError(ValueError):
    """
    Strict own-key mode: none of the caller's keys can look this IOC type up.
    A ``ValueError`` so the web service reports it as a validation error
    (never an empty "no findings" result). The message is user-facing.
    """


class LookupNotAllowedError(RuntimeError):
    """The caller may be served from its cache only, and the entry is gone."""


class EntryBusyError(RuntimeError):
    """Another request works on the same entry, and there is no result yet."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: object) -> datetime:
    """A stored provider timestamp; the epoch when it is missing or unreadable."""
    try:
        parsed = datetime.fromisoformat(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return datetime.fromtimestamp(0, timezone.utc)
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _cache_key(ioc_value: str, namespace: Optional[str]) -> str:
    """Shared cache key, or one private to a caller's namespace."""
    return f"{namespace}\x1f{ioc_value}" if namespace else ioc_value


class IOCEnricher:
    """
    Primary orchestrator for IOC enrichment.

    All components are injected during construction so they can be
    replaced in tests without monkey-patching.

    Args:
        config:       Optional Config class override.
        cache:        Optional Cache instance.
        ai_enabled:   Force-enable or force-disable AI analysis.
        auto_ai:      Ask the AI layer during :meth:`enrich` (default). False
                      (the web service): every result carries the rule-based
                      analysis, and only :attr:`ai` is asked, on request.
    """

    #: After a failed AI call (fresh result or AI-only upgrade), cache hits for
    #: that entry skip the AI step for this long (no waiting on a failing service).
    AI_UPGRADE_RETRY_SECONDS: float = 600.0
    #: Longest wait for another request on the same cache entry, and how many
    #: may wait for one entry: a waiting request occupies a server thread.
    ENTRY_WAIT_SECONDS: float = 15.0
    MAX_ENTRY_WAITERS: int = 2
    #: IOCs per completion request: without a VirusTotal key, and at most.
    DEFAULT_COMPLETION_BATCH: int = 10
    MAX_COMPLETION_BATCH: int = 50

    def __init__(
        self,
        config: type = Config,
        cache: Optional[Cache] = None,
        ai_enabled: Optional[bool] = None,
        auto_ai: bool = True,
    ) -> None:
        self._config = config
        self._cache = cache or Cache()
        self._scorer = RiskScorer()
        self._mapper = MITREMapper()
        self._reporter = ReportGenerator()

        # Build enabled providers from config
        self._providers = self._init_providers()

        # AI layer (optional)
        self._ai = AIAnalyzer(enabled=ai_enabled)
        self._auto_ai = auto_ai
        # Cache hits without an AI narrative get one AI-only upgrade attempt,
        # but not within AI_UPGRADE_RETRY_SECONDS of a failed AI call.
        self._clock = time.monotonic
        self._ai_upgrade_blocked_until: Dict[str, float] = {}
        # FastAPI serves requests from a thread pool: guard the shared map.
        self._ai_upgrade_lock = threading.Lock()

        # Requests for the same cache entry take turns: the second one finds
        # what the first one completed instead of asking the provider again.
        self._entry_locks = KeyedLocks()

        # Aggregator
        self._aggregator = ProviderAggregator(
            providers=self._providers,
            max_workers=config.MAX_CONCURRENT_REQUESTS,
            deadline_seconds=config.IOC_DEADLINE_SECONDS,
        )

        log.info(
            "IOCEnricher ready — %d provider(s) active, AI=%s, cache=%s",
            len(self._providers),
            self._ai.enabled,
            self._cache._enabled,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def ai(self) -> AIAnalyzer:
        """The AI layer, for a comment asked for explicitly."""
        return self._ai

    def enrich(
        self,
        raw_ioc: str,
        save_report: Optional[str] = None,   # "json" | "markdown" | None
        use_cache: bool = True,
        credentials: Optional[Mapping[str, str]] = None,
        cache_namespace: Optional[str] = None,
        refresh: bool = False,
        allow_lookup: Optional[Callable[[], bool]] = None,
        usage: Optional[UsageMeter] = None,
    ) -> EnrichmentResult:
        """
        Run the full enrichment pipeline for a single IOC.

        Args:
            raw_ioc:     Raw indicator string (will be sanitised and validated).
            save_report: When set to "json" or "markdown", saves a report file.
            use_cache:   Whether to check/write the cache (default: True).
            credentials: A user's own API keys by provider id (``virustotal``,
                         ``abuseipdb``, ...). Strict own-key mode: only these
                         keys are used; a provider without one is skipped,
                         never served by the server key. Raises
                         :class:`NoUsableProviderKeyError` when none of them
                         supports the IOC's type. ``None`` (CLI, API-key
                         clients) means the server keys.
            cache_namespace: The caller's private cache namespace (required with
                         *credentials*). Results are then never served to
                         anyone else, nor read from the shared cache. None
                         (CLI, library use) means the shared cache.
            refresh:     Do not read the cache, but store the new result.
            allow_lookup: Asked before a full lookup when the cache has no
                         entry; False raises :class:`LookupNotAllowedError`.
            usage:       Told about every request sent with *credentials*.

        A cached result with missing provider answers (rate limit, timeout,
        temporary error) is completed: only those providers are asked, once
        they are due, and the entry keeps its original expiry.

        Requests for the same entry take turns. One that cannot get its turn
        in time is served the stored result as it is, or raises
        :class:`EntryBusyError` when there is none.

        Returns:
            :class:`EnrichmentResult` — never raises (errors are encapsulated).

        Raises:
            ValueError: If the IOC is invalid or unrecognised.
        """
        started = _utc_now()
        # Any credentials at all (even only unknown ids) mean strict mode: the
        # server keys are never a fallback for them.
        strict = bool(credentials)
        own_keys = {k: v for k, v in (credentials or {}).items() if k in _PROVIDER_IDS and v}
        if strict and not cache_namespace:
            raise ValueError("credentials require a cache namespace")
        # A namespace without own keys still keeps the results private to its
        # caller: shared entries reveal what other users have looked up.

        # 1. Sanitise
        cleaned = sanitize_ioc(raw_ioc)

        # 2. Validate
        ioc, error = IOCValidator.validate(cleaned)
        if error or ioc is None:
            raise ValueError(error or "Invalid IOC.")

        ref = ioc_ref(ioc.value, ioc.ioc_type)
        log.info("Enriching %s", ref)

        # A user's keys must cover this IOC type; otherwise the result would
        # look like "no findings" while nothing was asked.
        if strict:
            self._require_own_key_for(own_keys, ioc.ioc_type)

        # 3. Without the cache: one full lookup, nothing stored
        if not use_cache:
            return self._look_up(ioc, own_keys, strict, save_report=save_report, usage=usage)

        cache_key = _cache_key(ioc.value, cache_namespace)
        with self._entry_locks.hold(
            cache_key, timeout=self.ENTRY_WAIT_SECONDS, max_waiters=self.MAX_ENTRY_WAITERS
        ) as our_turn:
            if not our_turn:
                stored = self._cache.get(cache_key)
                result = stored and self._from_cache(stored, ioc.value, ioc.ioc_type, cache_key)
                if not result:
                    raise EntryBusyError("Another request is looking this IOC up.")
                log.info("Entry busy — returning the stored result for %s", ref)
                self._complete(result, cache_key, own_keys, strict, ask=False, usage=usage)
                return result

            # 4. Cache lookup, completing what is missing
            cached = None if refresh else self._cache.get(cache_key)
            if cached:
                result = self._from_cache(cached, ioc.value, ioc.ioc_type, cache_key)
                if result is not None:
                    log.info("Cache hit — returning cached result for %s", ref)
                    self._complete(result, cache_key, own_keys, strict, usage=usage)
                    return result

            # 5. Full lookup
            if allow_lookup is not None and not allow_lookup():
                raise LookupNotAllowedError("No cached result and no lookup allowed.")
            return self._look_up(
                ioc, own_keys, strict, usage=usage, cache_key=cache_key, save_report=save_report,
                newer_than=started if refresh else None,
            )

    def has_cached(self, raw_ioc: str, cache_namespace: Optional[str]) -> bool:
        """
        True when this caller's own cache holds a live, readable result for
        *raw_ioc*, so serving it needs no full lookup. Never true without a
        namespace: a shared entry is not the caller's.
        """
        if not cache_namespace:
            return False
        ioc, error = IOCValidator.validate(sanitize_ioc(raw_ioc))
        if error or ioc is None:
            return False
        cached = self._cache.get(_cache_key(ioc.value, cache_namespace))
        if not cached:
            return False
        try:
            self._deserialise_cached(cached, ioc.value, ioc.ioc_type)
        except Exception:  # noqa: BLE001 — enrich() discards the entry
            return False
        return True

    def completion_pace(self, credentials: Optional[Mapping[str, str]] = None) -> Tuple[int, float]:
        """
        ``(IOCs per completion request, seconds until that many fit)`` for a
        caller. VirusTotal is the tightest limit, so it sets the pace when the
        caller has a key for it.
        """
        key = (credentials or {}).get("virustotal") if credentials else self._config.VIRUSTOTAL_API_KEY
        if not key:
            return self.DEFAULT_COMPLETION_BATCH, 0.0
        limiter = provider_base._default_limiter
        size = max(1, min(self.MAX_COMPLETION_BATCH, limiter.requests_per_minute("VirusTotal")))
        return size, limiter.retry_after("VirusTotal", size, credential=credential_id(key))

    # ------------------------------------------------------------------
    # Pipeline steps
    # ------------------------------------------------------------------

    @contextmanager
    def _providers_for(
        self, own_keys: Mapping[str, str], strict: bool, usage: Optional[UsageMeter] = None
    ) -> Iterator[ProviderAggregator]:
        """The aggregator a caller's lookups run on."""
        if not strict:
            yield self._aggregator
            return
        # A one-request aggregator: shut its worker pool down after use
        # (calls past the deadline finish on their own, then the threads go).
        aggregator = (
            self._aggregator_for(own_keys) if usage is None
            else self._aggregator_for(own_keys, usage)
        )
        try:
            yield aggregator
        finally:
            aggregator.close(wait=False)

    def _look_up(
        self,
        ioc: IOC,
        own_keys: Mapping[str, str],
        strict: bool,
        *,
        cache_key: Optional[str] = None,
        save_report: Optional[str] = None,
        newer_than: Optional[datetime] = None,
        usage: Optional[UsageMeter] = None,
    ) -> EnrichmentResult:
        """Ask every provider, analyse the answers and store them (*cache_key*)."""
        start = time.monotonic()
        cacheable = cache_key is not None and getattr(self._cache, "usable", True)
        with self._providers_for(own_keys, strict, usage) as aggregator:
            provider_results = aggregator.query(ioc.value, ioc.ioc_type)
            for pr in provider_results.values():
                completion.count_attempt(pr)
            if cache_key is not None and newer_than is not None:
                self._keep_newer_answers(provider_results, cache_key, ioc, newer_than)
            missing = completion.describe(
                provider_results, aggregator.slot_state, _utc_now(), cacheable=cacheable
            )

        # Deterministic scoring (hash-mode + EICAR-aware when type is hash)
        risk = self._scorer.score(
            provider_results, ioc_value=ioc.value, ioc_type=ioc.ioc_type
        )

        # MITRE ATT&CK mapping
        mitre = self._mapper.map(ioc.ioc_type, provider_results)

        # Optional AI analysis — advisory only, so it can never fail the
        # enrichment: any error leaves the deterministic analysis in place.
        # While provider answers are awaited it would be out of date at once.
        ai_analysis = None
        waiting = completion.is_waiting(missing)
        if not self._auto_ai or (self._ai.enabled and waiting):
            ai_analysis = self._ai.offline_analysis(risk, ioc_type=ioc.ioc_type)
        elif self._ai.enabled:
            try:
                serialised = {n: r.to_dict() for n, r in provider_results.items()}
                ai_analysis = self._ai.analyse(ioc.value, ioc.ioc_type, serialised, risk)
            except Exception as exc:  # noqa: BLE001
                log.warning(
                    "AI analysis raised %s — using the deterministic analysis.",
                    type(exc).__name__,
                )
                ai_analysis = self._ai.offline_analysis(
                    risk, ioc_type=ioc.ioc_type, ai_failed=True
                )

        elapsed = time.monotonic() - start

        result = EnrichmentResult(
            ioc=ioc.value,
            ioc_type=ioc.ioc_type,
            provider_results=provider_results,
            risk_score=risk,
            mitre_mappings=mitre,
            ai_analysis=ai_analysis,
            execution_time=elapsed,
            completion=missing,
        )

        # Cache write
        if cache_key is not None:
            self._cache.set(cache_key, result.to_dict())
            if self._auto_ai and self._ai.enabled and not waiting:
                has_narrative = ai_analysis is not None and ai_analysis.ai_provider != "none"
                self._note_ai_outcome(cache_key, has_narrative)

        # Save report (if requested)
        if save_report in ("json", "markdown"):
            self._reporter.save(result, save_report)  # type: ignore[arg-type]

        log.info(
            "Enrichment complete — %s score=%d level=%s (%.2fs)",
            ioc_ref(ioc.value, ioc.ioc_type),
            risk.score,
            risk.level.value,
            elapsed,
        )
        return result

    def _keep_newer_answers(
        self, results: Dict[str, ProviderResult], cache_key: str, ioc: IOC, since: datetime
    ) -> None:
        """
        A refresh that got no answer from a provider must not overwrite one
        another request stored after this refresh was asked for.
        """
        cached = self._cache.get(cache_key)
        if not cached:
            return
        try:
            stored = self._deserialise_cached(cached, ioc.value, ioc.ioc_type).provider_results
        except Exception:  # noqa: BLE001 — unreadable: nothing to keep
            return
        for name, result in results.items():
            other = stored.get(name)
            if (
                other is not None and completion.is_answer(other) and other.timestamp >= since
                and not completion.is_answer(result)
            ):
                results[name] = other

    def _complete(
        self, result: EnrichmentResult, cache_key: str, own_keys: Mapping[str, str], strict: bool,
        *, ask: bool = True, usage: Optional[UsageMeter] = None,
    ) -> None:
        """
        Ask the due pending providers of a cached *result*, bring everything
        derived from their answers up to date and store it (same expiry).
        With *ask* False only describe what is missing: nothing is called or
        stored.
        """
        results = result.provider_results
        ref = ioc_ref(result.ioc, result.ioc_type)
        changed = False
        if any(completion.missing_state(pr) is not None for pr in results.values()):
            with self._providers_for(own_keys, strict, usage) as aggregator:
                due = completion.due_providers(
                    results, aggregator.slot_state, _utc_now(),
                    max_wait=Config.RATE_LIMIT_MAX_WAIT_SECONDS,
                ) if ask else []
                if due:
                    answers = aggregator.query(result.ioc, result.ioc_type, only=due)
                    for name, answer in answers.items():
                        completion.count_attempt(answer, results.get(name))
                        results[name] = answer
                    changed = bool(answers)
                    self._reanalyse(
                        result, new_data=any(completion.is_answer(a) for a in answers.values())
                    )
                result.completion = completion.describe(
                    results, aggregator.slot_state, _utc_now(),
                    cacheable=getattr(self._cache, "usable", True),
                )
        if ask and self._auto_ai and not completion.is_waiting(result.completion):
            if self._upgrade_narrative(result, result.ioc, result.ioc_type, cache_key):
                log.info("Cached result for %s upgraded with an AI analysis", ref)
                changed = True
        if changed:
            # Never set(): completing a result must not extend its life.
            getattr(self._cache, "update", self._cache.set)(cache_key, result.to_dict())

    def _reanalyse(self, result: EnrichmentResult, *, new_data: bool) -> None:
        """Recompute score, MITRE and summary after provider results changed."""
        result.risk_score = self._scorer.score(
            result.provider_results, ioc_value=result.ioc, ioc_type=result.ioc_type
        )
        result.mitre_mappings = self._mapper.map(result.ioc_type, result.provider_results)
        narrative = result.ai_analysis
        # An AI narrative written without the new data may contradict the score.
        if narrative is not None and (new_data or narrative.ai_provider == "none"):
            result.ai_analysis = self._ai.offline_analysis(
                result.risk_score, ioc_type=result.ioc_type
            )

    def _from_cache(
        self, cached: dict, ioc_value: str, ioc_type: IOCType, cache_key: Optional[str] = None
    ) -> Optional[EnrichmentResult]:
        """
        Rebuild a cached result, or return None — after dropping the entry —
        when it cannot be read: a broken entry is a cache miss, never a
        failed enrichment or a result built from guesses.
        """
        try:
            result = self._deserialise_cached(cached, ioc_value, ioc_type)
            result.from_cache = True
            # Deterministic layers are pure functions of provider data:
            # recompute them so cached entries never carry stale scores,
            # lost explanation fields, or outdated MITRE claims.
            result.risk_score = self._scorer.score(
                result.provider_results,
                ioc_value=ioc_value,
                ioc_type=ioc_type,
            )
            result.mitre_mappings = self._mapper.map(ioc_type, result.provider_results)
            # A cached *offline* narrative quotes the old score; rebuild it.
            # Real AI narratives are kept as-is (no new AI call on cache hit);
            # entries from before the AI-reply validation never get here (the
            # cache drops older schema versions).
            narrative = result.ai_analysis
            if (not self._auto_ai) if narrative is None else narrative.ai_provider == "none":
                result.ai_analysis = self._ai.offline_analysis(
                    result.risk_score, ioc_type=ioc_type
                )
            return result
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "Discarding unreadable cache entry for %s (%s).",
                ioc_ref(ioc_value, ioc_type),
                type(exc).__name__,
            )
            invalidate = getattr(self._cache, "invalidate", None)
            if callable(invalidate):
                # The entry that failed — a user's namespaced one, not the shared one.
                invalidate(cache_key or ioc_value)
            return None

    def enrich_batch(
        self,
        raw_iocs: List[str],
        save_report: Optional[str] = None,
        use_cache: bool = True,
    ) -> List[EnrichmentResult | Exception]:
        """
        Enrich multiple IOCs sequentially and return all results.

        Args:
            raw_iocs:    List of indicator strings.
            save_report: Report format to save per IOC (None to skip).
            use_cache:   Whether to use the cache.

        Returns:
            List of :class:`EnrichmentResult` or :class:`ValueError` for
            invalid entries.  The caller decides how to handle failures.
        """
        results: List[EnrichmentResult | Exception] = []
        total = len(raw_iocs)

        for i, raw in enumerate(raw_iocs, 1):
            log.info("[%d/%d] Processing %s", i, total, ioc_ref(raw))
            try:
                r = self.enrich(raw, save_report=save_report, use_cache=use_cache)
                results.append(r)
            except Exception as exc:  # noqa: BLE001
                log.warning("Failed to enrich %s (%s)", ioc_ref(raw), type(exc).__name__)
                results.append(exc)

        return results

    def provider_status(self) -> Dict[str, bool]:
        """Return which providers are active."""
        return {p.name: True for p in self._providers}

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _upgrade_narrative(
        self, result: EnrichmentResult, ioc_value: str, ioc_type: IOCType, cache_key: str
    ) -> bool:
        """
        Give a cached result without an AI narrative one AI-only attempt on
        its cached provider data (no provider is queried). Returns ``True``
        when the result now carries an AI narrative and should be re-cached.
        """
        narrative = result.ai_analysis
        if not self._ai.enabled or (narrative is not None and narrative.ai_provider != "none"):
            return False
        now = self._clock()
        with self._ai_upgrade_lock:
            blocked_until = self._ai_upgrade_blocked_until.get(cache_key, 0.0)
        if now < blocked_until:
            return False
        try:
            serialised = {n: r.to_dict() for n, r in result.provider_results.items()}
            upgraded = self._ai.analyse(ioc_value, ioc_type, serialised, result.risk_score)
        except Exception as exc:  # noqa: BLE001 — advisory layer, never fails a hit
            log.warning("AI upgrade of a cached result raised %s.", type(exc).__name__)
            upgraded = None
        if upgraded is None or upgraded.ai_provider == "none":
            self._note_ai_outcome(cache_key, False)
            if upgraded is not None:
                result.ai_analysis = upgraded
            return False
        self._note_ai_outcome(cache_key, True)
        result.ai_analysis = upgraded
        return True

    def _note_ai_outcome(self, cache_key: str, succeeded: bool) -> None:
        """Start the entry's AI back-off after a failed call, or clear it."""
        with self._ai_upgrade_lock:
            if succeeded:
                self._ai_upgrade_blocked_until.pop(cache_key, None)
                return
            now = self._clock()
            if len(self._ai_upgrade_blocked_until) > 1000:
                self._ai_upgrade_blocked_until = {
                    k: v for k, v in self._ai_upgrade_blocked_until.items() if v > now
                }
            self._ai_upgrade_blocked_until[cache_key] = now + self.AI_UPGRADE_RETRY_SECONDS

    def _provider_candidates(self) -> list:
        """(provider id, server key, class) for every known provider."""
        cfg = self._config
        return [
            ("virustotal", cfg.VIRUSTOTAL_API_KEY, VirusTotalProvider),
            ("abuseipdb", cfg.ABUSEIPDB_API_KEY, AbuseIPDBProvider),
            ("shodan", cfg.SHODAN_API_KEY, ShodanProvider),
            ("otx", cfg.OTX_API_KEY, OTXProvider),
            ("crowdsec", cfg.CROWDSEC_CTI_KEY, CrowdSecProvider),
            ("zerobounce", cfg.ZEROBOUNCE_API_KEY, ZeroBounceProvider),
        ]

    def _require_own_key_for(self, own_keys: Mapping[str, str], ioc_type: IOCType) -> None:
        """Raise :class:`NoUsableProviderKeyError` unless an own key supports *ioc_type*."""
        candidates = self._provider_candidates()
        if any(
            provider_id in own_keys and ioc_type in getattr(cls, "SUPPORTED_IOC_TYPES", ())
            for provider_id, _key, cls in candidates
        ):
            return
        supporting = [
            _PROVIDER_NAMES[provider_id] for provider_id, _key, cls in candidates
            if ioc_type in getattr(cls, "SUPPORTED_IOC_TYPES", ())
        ]
        raise NoUsableProviderKeyError(
            f"Bu IOC türü ({ioc_type.value}) için doğrulanmış bir provider API key'iniz yok. "
            f"Destekleyen provider'lar: {', '.join(supporting) or '-'}. "
            "API Key'lerim sayfasından birini ekleyip doğrulayın."
        )

    def _aggregator_for(
        self, own_keys: Mapping[str, str], usage: Optional[UsageMeter] = None
    ) -> ProviderAggregator:
        """A one-request aggregator with the user's own keys only (strict mode)."""
        providers = []
        for provider_id, _server_key, cls in self._provider_candidates():
            key = own_keys.get(provider_id)
            if key:
                provider = cls(api_key=key, timeout=self._config.REQUEST_TIMEOUT)
                if usage is not None:
                    provider.on_sent = usage.for_provider(provider_id)
                providers.append(provider)
        return ProviderAggregator(
            providers=providers,
            max_workers=self._config.MAX_CONCURRENT_REQUESTS,
            deadline_seconds=self._config.IOC_DEADLINE_SECONDS,
        )

    def _init_providers(self) -> list:
        """Instantiate enabled providers from Config."""
        candidates = [(key, cls) for _id, key, cls in self._provider_candidates()]
        providers = []
        for key, cls in candidates:
            if key:
                providers.append(cls(api_key=key, timeout=self._config.REQUEST_TIMEOUT))
                log.debug("Provider enabled: %s", cls.__name__)
            else:
                log.debug("Provider disabled (no API key): %s", cls.__name__)
        return providers

    def _deserialise_cached(
        self, data: dict, ioc_value: str, ioc_type: IOCType
    ) -> EnrichmentResult:
        """Re-hydrate a cached result dict into an EnrichmentResult."""
        from .models.result import (
            ProviderResult, ProviderStatus, RiskScore, RiskLevel, ScoreBreakdown
        )

        # Rebuild provider results
        prs: Dict[str, ProviderResult] = {}
        for name, pr in data.get("threat_intelligence", {}).items():
            prs[name] = ProviderResult(
                provider=name,
                status=ProviderStatus(pr.get("status", "error")),
                data=pr.get("data"),
                error=pr.get("error"),
                response_time=pr.get("response_time", 0.0),
                timestamp=_parse_time(pr.get("timestamp")),
                failure=pr.get("failure"),
                attempts=int(pr.get("attempts") or 0),
            )

        # Rebuild risk score
        ra = data.get("risk_assessment", {})
        bd_raw = ra.get("breakdown", {})
        risk = RiskScore(
            score=ra.get("score", 0),
            level=RiskLevel(ra.get("level", "LOW")),
            breakdown=ScoreBreakdown(**{k: bd_raw.get(k, 0) for k in ScoreBreakdown.__dataclass_fields__}),
            reasons=ra.get("reasons", []),
            active_data_points=ra.get("active_data_points", []),
            detection_confidence=ra.get("detection_confidence", 0.0),
            evidence_strength=ra.get("evidence_strength"),
            is_known_test_file=bool(ra.get("is_known_test_file", False)),
            test_file_family=ra.get("test_file_family"),
            operational_risk_note=ra.get("operational_risk_note"),
            vt_detection_ratio=ra.get("vt_detection_ratio"),
        )

        # Rebuild MITRE entries
        from .models.result import MITREEntry
        mitre = [
            MITREEntry(**m) for m in data.get("mitre_attack", [])
        ]

        # Rebuild AI analysis
        from .models.result import AIAnalysis, Recommendation, WeakSignal
        ai_raw = data.get("ai_analysis")
        ai = None
        if ai_raw:
            prio_recs = [
                Recommendation(
                    action=rec.get("action", ""),
                    priority=rec.get("priority", "medium"),
                    rationale=rec.get("rationale", ""),
                )
                for rec in ai_raw.get("prioritized_recommendations", [])
            ]
            weak = [
                WeakSignal(message=ws.get("message", ""), signal_type=ws.get("type", "weak_evidence"))
                for ws in ai_raw.get("weak_signals", [])
            ]
            ai = AIAnalysis(
                summary=ai_raw.get("summary", ""),
                analyst_note=ai_raw.get("analyst_note", ""),
                key_findings=ai_raw.get("key_findings", []),
                recommendations=ai_raw.get("recommendations", []),
                prioritized_recommendations=prio_recs,
                tags=ai_raw.get("tags", []),
                detection_confidence=ai_raw.get("detection_confidence", 0.0),
                ai_confidence=ai_raw.get("ai_confidence", 0.0),
                active_data_points=ai_raw.get("active_data_points", []),
                interpreted_fields=ai_raw.get("interpreted_fields", []),
                skipped_fields=ai_raw.get("skipped_fields", []),
                requires_human_review=ai_raw.get("requires_human_review", False),
                why_malicious=ai_raw.get("why_malicious", []),
                why_benign=ai_raw.get("why_benign", []),
                weak_signals=weak,
                ai_provider=ai_raw.get("provider", "unknown"),
            )

        meta = data.get("metadata", {})
        return EnrichmentResult(
            ioc=ioc_value,
            ioc_type=ioc_type,
            provider_results=prs,
            risk_score=risk,
            mitre_mappings=mitre,
            ai_analysis=ai,
            execution_time=meta.get("execution_time_s", 0.0),
            from_cache=True,
        )
