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
from pathlib import Path
from typing import Dict, List, Mapping, Optional

from .core.validator import IOCValidator, sanitize_ioc
from .core.aggregator import ProviderAggregator
from .core.scoring import RiskScorer
from .core.analyzer import AIAnalyzer
from .mitre.mapper import MITREMapper
from .models import IOCType, EnrichmentResult
from .providers import (
    VirusTotalProvider,
    AbuseIPDBProvider,
    ShodanProvider,
    OTXProvider,
    GreyNoiseProvider,
    ZeroBounceProvider,
)
from .reports.generator import ReportGenerator
from .utils.cache import Cache
from .utils.config import Config
from .utils.logger import get_logger, ioc_ref

log = get_logger(__name__)


_PROVIDER_IDS = frozenset(
    {"virustotal", "abuseipdb", "shodan", "otx", "greynoise", "zerobounce"}
)


#: Display names for user-facing messages, by provider id.
_PROVIDER_NAMES = {
    "virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "shodan": "Shodan",
    "otx": "AlienVault OTX", "greynoise": "GreyNoise", "zerobounce": "ZeroBounce",
}


class NoUsableProviderKeyError(ValueError):
    """
    Strict own-key mode: none of the caller's keys can look this IOC type up.
    A ``ValueError`` so the web service reports it as a validation error
    (never an empty "no findings" result). The message is user-facing.
    """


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
    """

    #: After a failed AI call (fresh result or AI-only upgrade), cache hits for
    #: that entry skip the AI step for this long (no waiting on a failing service).
    AI_UPGRADE_RETRY_SECONDS: float = 600.0

    def __init__(
        self,
        config: type = Config,
        cache: Optional[Cache] = None,
        ai_enabled: Optional[bool] = None,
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
        # Cache hits without an AI narrative get one AI-only upgrade attempt,
        # but not within AI_UPGRADE_RETRY_SECONDS of a failed AI call.
        self._clock = time.monotonic
        self._ai_upgrade_blocked_until: Dict[str, float] = {}
        # FastAPI serves requests from a thread pool: guard the shared map.
        self._ai_upgrade_lock = threading.Lock()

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

    def enrich(
        self,
        raw_ioc: str,
        save_report: Optional[str] = None,   # "json" | "markdown" | None
        use_cache: bool = True,
        credentials: Optional[Mapping[str, str]] = None,
        cache_namespace: Optional[str] = None,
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

        Returns:
            :class:`EnrichmentResult` — never raises (errors are encapsulated).

        Raises:
            ValueError: If the IOC is invalid or unrecognised.
        """
        start = time.monotonic()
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

        # 3. Cache lookup
        if use_cache:
            cache_key = _cache_key(ioc.value, cache_namespace)
            cached = self._cache.get(cache_key)
            if cached:
                result = self._from_cache(cached, ioc.value, ioc.ioc_type, cache_key)
                if result is not None:
                    log.info("Cache hit — returning cached result for %s", ref)
                    if self._upgrade_narrative(result, ioc.value, ioc.ioc_type, cache_key):
                        self._cache.set(cache_key, result.to_dict())
                        log.info("Cached result for %s upgraded with an AI analysis", ref)
                    return result

        # 4. Query providers
        if strict:
            # A one-request aggregator: shut its worker pool down after use
            # (calls past the deadline finish on their own, then the threads go).
            aggregator = self._aggregator_for(own_keys)
            try:
                provider_results = aggregator.query(ioc.value, ioc.ioc_type)
            finally:
                aggregator.close(wait=False)
        else:
            provider_results = self._aggregator.query(ioc.value, ioc.ioc_type)

        # 5. Deterministic scoring (hash-mode + EICAR-aware when type is hash)
        risk = self._scorer.score(
            provider_results, ioc_value=ioc.value, ioc_type=ioc.ioc_type
        )

        # 6. MITRE ATT&CK mapping
        mitre = self._mapper.map(ioc.ioc_type, provider_results)

        # 7. Optional AI analysis — advisory only, so it can never fail the
        # enrichment: any error leaves the deterministic analysis in place.
        ai_analysis = None
        if self._ai.enabled:
            try:
                serialised = {n: r.to_dict() for n, r in provider_results.items()}
                ai_analysis = self._ai.analyse(ioc.value, ioc.ioc_type, serialised, risk)
            except Exception as exc:  # noqa: BLE001
                log.warning(
                    "AI analysis raised %s — using the deterministic analysis.",
                    type(exc).__name__,
                )
                ai_analysis = self._ai.offline_analysis(risk, ioc_type=ioc.ioc_type)

        elapsed = time.monotonic() - start

        result = EnrichmentResult(
            ioc=ioc.value,
            ioc_type=ioc.ioc_type,
            provider_results=provider_results,
            risk_score=risk,
            mitre_mappings=mitre,
            ai_analysis=ai_analysis,
            execution_time=elapsed,
        )

        # 8. Cache write
        if use_cache:
            cache_key = _cache_key(ioc.value, cache_namespace)
            self._cache.set(cache_key, result.to_dict())
            if self._ai.enabled:
                has_narrative = ai_analysis is not None and ai_analysis.ai_provider != "none"
                self._note_ai_outcome(cache_key, has_narrative)

        # 9. Save report (if requested)
        if save_report in ("json", "markdown"):
            self._reporter.save(result, save_report)  # type: ignore[arg-type]

        log.info(
            "Enrichment complete — %s score=%d level=%s (%.2fs)",
            ref,
            risk.score,
            risk.level.value,
            elapsed,
        )
        return result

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
            if result.ai_analysis is not None and result.ai_analysis.ai_provider == "none":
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
            ("greynoise", cfg.GREYNOISE_API_KEY, GreyNoiseProvider),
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

    def _aggregator_for(self, own_keys: Mapping[str, str]) -> ProviderAggregator:
        """A one-request aggregator with the user's own keys only (strict mode)."""
        providers = []
        for provider_id, _server_key, cls in self._provider_candidates():
            key = own_keys.get(provider_id)
            if key:
                providers.append(cls(api_key=key, timeout=self._config.REQUEST_TIMEOUT))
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
        from datetime import datetime

        # Rebuild provider results
        prs: Dict[str, ProviderResult] = {}
        for name, pr in data.get("threat_intelligence", {}).items():
            prs[name] = ProviderResult(
                provider=name,
                status=ProviderStatus(pr.get("status", "error")),
                data=pr.get("data"),
                error=pr.get("error"),
                response_time=pr.get("response_time", 0.0),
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
