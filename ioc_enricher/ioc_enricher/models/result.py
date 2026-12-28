"""
Result models for enrichment, scoring, and MITRE ATT&CK mapping.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from .ioc import IOCType


# ---------------------------------------------------------------------------
# Provider response
# ---------------------------------------------------------------------------

class ProviderStatus(str, Enum):
    """Outcome of a single provider query."""

    SUCCESS = "success"
    ERROR = "error"
    NOT_FOUND = "not_found"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    UNSUPPORTED = "unsupported"


def _utc_now() -> datetime:
    """The current time as an aware UTC datetime (serialises with "+00:00")."""
    return datetime.now(timezone.utc)


@dataclass
class ProviderResult:
    """
    Standardised result returned by every provider.

    Attributes:
        provider:       Human-readable provider name.
        status:         Outcome of the query.
        data:           Normalised data dict (None on failure).
        error:          User-safe error message (None on success).
        response_time:  Round-trip time in seconds.
        timestamp:      UTC timestamp of the query.
        failure:        Why there is no answer, for a later completion:
                        "temporary" (timeout, 5xx, connection), "not_sent",
                        "key_rejected"; None otherwise.
        attempts:       Temporary failures so far for this IOC.
    """

    provider: str
    status: ProviderStatus
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    response_time: float = 0.0
    timestamp: datetime = field(default_factory=_utc_now)
    failure: Optional[str] = None
    attempts: int = 0

    def is_success(self) -> bool:
        """Return True when the provider returned usable data."""
        return self.status == ProviderStatus.SUCCESS

    def to_dict(self) -> Dict[str, Any]:
        """Serialise to a plain dictionary for JSON output."""
        out: Dict[str, Any] = {
            "provider": self.provider,
            "status": self.status.value,
            "data": self.data,
            "error": self.error,
            "response_time": round(self.response_time, 3),
            "timestamp": self.timestamp.isoformat(),
        }
        if self.failure:
            out["failure"] = self.failure
        if self.attempts:
            out["attempts"] = self.attempts
        return out


@dataclass
class ProviderCompletion:
    """One missing provider answer (see ``core.completion``)."""

    name: str
    state: str                      # "pending" | "failed"
    reason: str
    retry_after_seconds: Optional[int] = None
    attempts: int = 0
    max_attempts: int = 0


@dataclass
class Completion:
    """What a result still misses; describes one response, never cached."""

    state: str                      # "pending" | "failed"
    retryable: bool
    retry_after_seconds: Optional[int] = None
    providers: List[ProviderCompletion] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

class RiskLevel(str, Enum):
    """Human-readable risk classification."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @classmethod
    def from_score(cls, score: int) -> "RiskLevel":
        """Map a 0-100 numeric score to a risk level using configurable thresholds."""
        # Import here to avoid circular imports; Config is a simple class attr store
        try:
            from ..utils.config import Config
            low_max = Config.SCORE_LOW_MAX
            med_max = Config.SCORE_MEDIUM_MAX
            high_max = Config.SCORE_HIGH_MAX
        except Exception:
            low_max, med_max, high_max = 20, 50, 80
        if score <= low_max:
            return cls.LOW
        if score <= med_max:
            return cls.MEDIUM
        if score <= high_max:
            return cls.HIGH
        return cls.CRITICAL


@dataclass
class ScoreBreakdown:
    """Per-provider contribution to the final risk score."""

    virustotal: int = 0
    abuseipdb: int = 0
    shodan: int = 0
    otx: int = 0
    crowdsec: int = 0
    zerobounce: int = 0

    def total(self) -> int:
        return min(
            100,
            self.virustotal
            + self.abuseipdb
            + self.shodan
            + self.otx
            + self.crowdsec
            + self.zerobounce,
        )


@dataclass
class ScoreAdjustment:
    """
    A deterministic, non-provider score component (URL pattern lift, hash
    evidence floor, VT floor, …). ``breakdown.total() + sum(points)`` always
    equals :attr:`RiskScore.score`, so every point shown is explained.
    """

    key: str
    label: str
    points: int


@dataclass
class RiskScore:
    """
    Deterministic risk assessment computed from provider data.

    Attributes:
        score:                Final 0-100 numeric score.
        level:                Categorical risk level.
        breakdown:            Per-provider contribution.
        reasons:              Short human-readable explanations.
        active_data_points:   Which specific fields drove the score.
        detection_confidence: Quality-weighted confidence in the verdict (0-1).
        evidence_strength:    Qualitative bucket: weak | moderate | strong | very_strong.
        is_known_test_file:   True iff the IOC matches a known AV test-file family.
        test_file_family:     The test-file family name (e.g. "EICAR") when known.
        operational_risk_note: Human-readable note distinguishing operational
                              risk from raw provider verdicts (e.g. test file).
        vt_detection_ratio:   VirusTotal malicious/total ratio when available.
    """

    score: int
    level: RiskLevel
    breakdown: ScoreBreakdown
    reasons: List[str] = field(default_factory=list)
    active_data_points: List[str] = field(default_factory=list)
    detection_confidence: float = 0.0
    evidence_strength: Optional[str] = None
    is_known_test_file: bool = False
    test_file_family: Optional[str] = None
    operational_risk_note: Optional[str] = None
    vt_detection_ratio: Optional[float] = None
    # URL-mode signals — populated only when the IOC is a URL.
    # Canonical tokens (e.g. "ip_based_url", "non_standard_port",
    # "script_payload", "suspicious_path", "plain_http_ip", "benign_host").
    url_pattern_signals: List[str] = field(default_factory=list)
    # Provider category labels normalised to canonical malicious tokens
    # (e.g. "known infection source", "malware", "phishing").
    suspicious_categories: List[str] = field(default_factory=list)
    # Canonical names of the deterministic floors/boosts that fired on top
    # of the per-provider envelope (e.g. "phishing_fraud_plus_vt_floor",
    # "vt_detection_floor_45", "otx_pulses_corroboration",
    # "download_binary_content_type"). Lets the UI explain why the final
    # score is higher than the sum of provider contributions.
    applied_floors: List[str] = field(default_factory=list)
    # Human-readable explanation surfaced alongside the breakdown when the
    # final score is higher than the provider-only sum. ``None`` when the
    # provider envelope already explains the score.
    calibration_note: Optional[str] = None
    # Itemised non-provider components; reconciles breakdown with score.
    score_adjustments: List[ScoreAdjustment] = field(default_factory=list)
    # Provider coverage — distinguishes "no evidence" from "evidence of
    # benignness". One of "complete" | "partial" | "insufficient_data";
    # ``None`` for results produced before this field existed.
    evidence_status: Optional[str] = None
    # {"queried", "responded", "failed", "not_found"} provider counts.
    provider_coverage: Dict[str, int] = field(default_factory=dict)
    # Providers that were queried but failed (error / timeout / rate limit).
    unavailable_providers: List[str] = field(default_factory=list)
    # True when VirusTotal detections contradict a source that vouches for the
    # IP (CrowdSec safe / benign / false positive, AbuseIPDB whitelist): a person has to decide.
    requires_human_review: Optional[bool] = None
    # Why: "conflict" (a source vouches for the IP) or "scanner" (a known
    # internet scanner). ``None`` when the score asks for no review.
    review_cause: Optional[str] = None
    # True only for a LOW score that VirusTotal's engines confirmed (it
    # answered, 0 malicious, 0 suspicious) and that AbuseIPDB / CrowdSec do not contradict.
    # ``None`` for results from before this field.
    no_known_threat: Optional[bool] = None

    @property
    def verdict(self) -> str:
        """What to show: the level, or "UNKNOWN" when nothing supports it."""
        return "UNKNOWN" if self.evidence_status == "insufficient_data" else self.level.value


# ---------------------------------------------------------------------------
# MITRE ATT&CK mapping
# ---------------------------------------------------------------------------

@dataclass
class MITREEntry:
    """A single MITRE ATT&CK tactic / technique mapping."""

    tactic: str
    technique_id: str
    technique_name: str
    description: str
    # How directly the evidence supports the technique:
    #   "observed"   — the provider directly observed the behaviour
    #   "reported"   — threat-intel reports/categories attribute it
    #   "contextual" — infrastructure/exposure that *may* enable it
    basis: str = "reported"
    # Short, human-readable statement of the supporting provider signal.
    evidence: str = ""


# ---------------------------------------------------------------------------
# AI analysis (optional, may be disabled)
# ---------------------------------------------------------------------------

@dataclass
class Recommendation:
    """A single actionable recommendation with priority."""

    action: str
    priority: str = "medium"   # "critical" | "high" | "medium" | "low"
    rationale: str = ""


@dataclass
class WeakSignal:
    """Contradiction or weak-evidence warning produced by the AI layer."""

    message: str
    signal_type: str = "weak_evidence"   # "weak_evidence" | "contradiction" | "single_source"


@dataclass
class AIAuditTrail:
    """Metadata about the AI call — logged for every request."""

    model: str = ""
    fields_sent: List[str] = field(default_factory=list)
    fields_redacted: List[str] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_s: float = 0.0
    timestamp: datetime = field(default_factory=_utc_now)


@dataclass
class AIAnalysis:
    """
    Optional AI-generated narrative layer on top of deterministic scoring.

    All fields have safe defaults so the rest of the system can proceed
    even when AI analysis is disabled or fails.

    New fields vs original:
        analyst_note        — technical complement to the plain-language summary
        detection_confidence — deterministic layer confidence (0-1)
        ai_confidence       — AI narrative confidence (0-1)
        active_data_points  — which provider fields actually drove the AI output
        interpreted_fields  — fields AI used vs skipped
        requires_human_review — flag when evidence is ambiguous
        why_malicious       — evidence FOR malicious classification
        why_benign          — evidence AGAINST (normal behaviour explanation)
        weak_signals        — contradictions / single-source warnings
        prioritized_recommendations — Recommendation objects (replaces flat list)
        audit_trail         — AI call metadata
    """

    summary: str = ""
    analyst_note: str = ""
    key_findings: List[str] = field(default_factory=list)
    # Legacy flat list kept for backwards compat; prefer prioritized_recommendations
    recommendations: List[str] = field(default_factory=list)
    prioritized_recommendations: List[Recommendation] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    # Confidence split
    detection_confidence: float = 0.0   # deterministic layer
    ai_confidence: float = 0.0          # AI narrative
    # Transparency fields
    active_data_points: List[str] = field(default_factory=list)
    interpreted_fields: List[str] = field(default_factory=list)
    skipped_fields: List[str] = field(default_factory=list)
    # Decision support
    requires_human_review: bool = False
    why_malicious: List[str] = field(default_factory=list)
    why_benign: List[str] = field(default_factory=list)
    weak_signals: List[WeakSignal] = field(default_factory=list)
    # Audit
    audit_trail: Optional[AIAuditTrail] = None
    ai_provider: str = "none"

    # ------------------------------------------------------------------
    # Back-compat: keep single confidence property pointing to ai_confidence
    # ------------------------------------------------------------------
    @property
    def confidence(self) -> float:
        return self.ai_confidence

    @confidence.setter
    def confidence(self, value: float) -> None:
        self.ai_confidence = value


# ---------------------------------------------------------------------------
# Final enrichment result
# ---------------------------------------------------------------------------

@dataclass
class EnrichmentResult:
    """
    Top-level result object returned by the enrichment pipeline.

    Attributes:
        ioc:                The queried indicator value.
        ioc_type:           Detected indicator type.
        provider_results:   Dict of provider name → ProviderResult.
        risk_score:         Deterministic score object.
        mitre_mappings:     Optional MITRE ATT&CK entries.
        ai_analysis:        Optional AI narrative (may be None).
        execution_time:     Wall-clock seconds for the full pipeline.
        timestamp:          UTC time of enrichment.
        from_cache:         True when results were served from cache.
    """

    ioc: str
    ioc_type: IOCType
    provider_results: Dict[str, ProviderResult]
    risk_score: RiskScore
    mitre_mappings: List[MITREEntry] = field(default_factory=list)
    ai_analysis: Optional[AIAnalysis] = None
    execution_time: float = 0.0
    timestamp: datetime = field(default_factory=_utc_now)
    from_cache: bool = False
    completion: Optional[Completion] = None

    def to_dict(self) -> Dict[str, Any]:
        """Serialise the full result to a plain dictionary."""
        return {
            "metadata": {
                "ioc": self.ioc,
                "ioc_type": self.ioc_type.value,
                "timestamp": self.timestamp.isoformat(),
                "execution_time_s": round(self.execution_time, 3),
                "from_cache": self.from_cache,
            },
            "risk_assessment": {
                "score": self.risk_score.score,
                "level": self.risk_score.level.value,
                "verdict": self.risk_score.verdict,
                "requires_human_review": self.risk_score.requires_human_review,
                "review_cause": self.risk_score.review_cause,
                "no_known_threat": self.risk_score.no_known_threat,
                "detection_confidence": self.risk_score.detection_confidence,
                "reasons": self.risk_score.reasons,
                "active_data_points": self.risk_score.active_data_points,
                "evidence_strength": self.risk_score.evidence_strength,
                "is_known_test_file": self.risk_score.is_known_test_file,
                "test_file_family": self.risk_score.test_file_family,
                "operational_risk_note": self.risk_score.operational_risk_note,
                "vt_detection_ratio": self.risk_score.vt_detection_ratio,
                "url_pattern_signals": list(
                    getattr(self.risk_score, "url_pattern_signals", []) or []
                ),
                "suspicious_categories": list(
                    getattr(self.risk_score, "suspicious_categories", []) or []
                ),
                "applied_floors": list(
                    getattr(self.risk_score, "applied_floors", []) or []
                ),
                "calibration_note": getattr(
                    self.risk_score, "calibration_note", None
                ),
                "score_adjustments": [
                    {"key": a.key, "label": a.label, "points": a.points}
                    for a in getattr(self.risk_score, "score_adjustments", []) or []
                ],
                "evidence_status": getattr(self.risk_score, "evidence_status", None),
                "provider_coverage": dict(
                    getattr(self.risk_score, "provider_coverage", {}) or {}
                ),
                "unavailable_providers": list(
                    getattr(self.risk_score, "unavailable_providers", []) or []
                ),
                "breakdown": {
                    "virustotal": self.risk_score.breakdown.virustotal,
                    "abuseipdb": self.risk_score.breakdown.abuseipdb,
                    "shodan": self.risk_score.breakdown.shodan,
                    "otx": self.risk_score.breakdown.otx,
                    "crowdsec": self.risk_score.breakdown.crowdsec,
                    "zerobounce": self.risk_score.breakdown.zerobounce,
                },
            },
            "threat_intelligence": {
                name: res.to_dict()
                for name, res in self.provider_results.items()
            },
            "mitre_attack": [
                {
                    "tactic": m.tactic,
                    "technique_id": m.technique_id,
                    "technique_name": m.technique_name,
                    "description": m.description,
                    "basis": m.basis,
                    "evidence": m.evidence,
                }
                for m in self.mitre_mappings
            ],
            "ai_analysis": (
                {
                    "summary": self.ai_analysis.summary,
                    "analyst_note": self.ai_analysis.analyst_note,
                    "key_findings": self.ai_analysis.key_findings,
                    "recommendations": self.ai_analysis.recommendations,
                    "prioritized_recommendations": [
                        {
                            "action": r.action,
                            "priority": r.priority,
                            "rationale": r.rationale,
                        }
                        for r in self.ai_analysis.prioritized_recommendations
                    ],
                    "tags": self.ai_analysis.tags,
                    "detection_confidence": self.ai_analysis.detection_confidence,
                    "ai_confidence": self.ai_analysis.ai_confidence,
                    "active_data_points": self.ai_analysis.active_data_points,
                    "interpreted_fields": self.ai_analysis.interpreted_fields,
                    "skipped_fields": self.ai_analysis.skipped_fields,
                    "requires_human_review": self.ai_analysis.requires_human_review,
                    "why_malicious": self.ai_analysis.why_malicious,
                    "why_benign": self.ai_analysis.why_benign,
                    "weak_signals": [
                        {"message": w.message, "type": w.signal_type}
                        for w in self.ai_analysis.weak_signals
                    ],
                    "audit_trail": (
                        {
                            "model": self.ai_analysis.audit_trail.model,
                            "fields_sent": self.ai_analysis.audit_trail.fields_sent,
                            "fields_redacted": self.ai_analysis.audit_trail.fields_redacted,
                            "prompt_tokens": self.ai_analysis.audit_trail.prompt_tokens,
                            "completion_tokens": self.ai_analysis.audit_trail.completion_tokens,
                            "latency_s": round(self.ai_analysis.audit_trail.latency_s, 3),
                            "timestamp": self.ai_analysis.audit_trail.timestamp.isoformat(),
                        }
                        if self.ai_analysis.audit_trail
                        else None
                    ),
                    "provider": self.ai_analysis.ai_provider,
                }
                if self.ai_analysis
                else None
            ),
        }
