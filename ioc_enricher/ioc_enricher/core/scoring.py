"""
Deterministic risk scoring engine.

This module computes a final 0-100 risk score from provider data
without relying on any AI model.  The score is reproducible, auditable,
and forms the baseline of the two-layer analysis model.

Per-provider scoring envelope
─────────────────────────────
Provider       Max pts  Key signal
──────────────────────────────────────────────────────────────────────
VirusTotal       35     malicious engine ratio
AbuseIPDB        25     abuse confidence score
OTX              15     pulse count
Shodan           10     exposed critical ports + CVE count
CrowdSec         10     malicious reputation
ZeroBounce        5     toxic / spam-trap / abuse / disposable, new domain

Total cap        100

Hash-mode calibration (applied on top of per-provider points)
─────────────────────────────────────────────────────────────
The per-provider envelope above gives accurate *relative* contributions
but cannot, by itself, take a hash with 65/75 VirusTotal detections above
~45 points — which is insufficient for SOC triage. For hash IOCs we apply
an additional, evidence-quality-driven floor that lifts the final score
into HIGH/CRITICAL when reputation evidence is strong.

The floor is applied *after* normal scoring and never lowers the score.
Thresholds (hash IOCs only):

  * VT ratio >= 0.80 AND total_engines >= 20      → floor 85, level >= HIGH
  * VT ratio >= 0.50 AND malicious_count >= 10    → floor 75, level >= HIGH
  * VT ratio >= 0.20 AND malicious_count >= 5     → floor 55, level >= MEDIUM
  * + OTX pulse_count >= 10  with strong VT       → floor 85, det_conf >= 0.80
  * + OTX pulse_count >= 25  with strong VT       → floor 90, det_conf >= 0.90

Known test files (EICAR) keep the strong evidence_strength signal but
the operational risk note flags them as detection-validation samples so
the AI layer and frontend can present them appropriately.

URL-mode calibration
────────────────────
URL shape (IP host, port, path tokens, plain HTTP) adds at most 20 points —
the top of LOW — and the only shape-only floor is the documented triad
(IP + non-standard port + executable extension → 45, MEDIUM). Higher URL
floors need provider evidence: VirusTotal detections or a malicious
category. The benign-host allowlist suppresses the shape rules only;
provider evidence counts on every host.

Risk levels (configurable via Config)
─────────────────────────────────────
0–20   LOW
21–50  MEDIUM
51–80  HIGH
81–100 CRITICAL
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ..models.ioc import IOCType
from ..models.result import (
    ProviderResult,
    ProviderStatus,
    RiskLevel,
    RiskScore,
    ScoreAdjustment,
    ScoreBreakdown,
)
from ..utils.logger import get_logger
from .eicar import known_test_file_family

log = get_logger(__name__)

# Maximum possible points across all providers (used for detection_confidence)
_MAX_POSSIBLE_SCORE = 100

# Ports that significantly increase risk if exposed
_HIGH_RISK_PORTS = {
    21, 22, 23, 25, 445, 1433, 1521, 3306, 3389,
    5432, 5900, 6379, 27017, 11211,
}

# --- URL pattern signal constants -----------------------------------------
#
# Suspicious script/binary extensions commonly seen in malware delivery URLs
# (loaders, droppers, Mirai/Mozi-style payloads). Lowercase, dot-prefixed.
_SUSPICIOUS_URL_EXTENSIONS: frozenset[str] = frozenset({
    ".sh", ".exe", ".dll", ".bat", ".cmd", ".ps1",
    ".vbs", ".jar", ".scr",
})

# Substrings (case-insensitive) that flag a URL path/filename as
# payload-shaped. These match the families described in the spec
# (loader/dropper/update.exe/install.exe/gate/panel/bot/mirai/mozi/etc.).
_SUSPICIOUS_URL_PATH_TOKENS: tuple[str, ...] = (
    "bin.sh", "payload", "loader", "dropper", "update.exe",
    "install.exe", "gate", "panel", "bot", "mirai", "mozi",
    "wget.sh", "/bins", "/bin/",
    # Phishing/distribution-shaped paths often seen alongside HTTP 200 +
    # application/octet-stream content-type.
    "download.php", "download.aspx", "/download", "/get.php", "invoice",
    "secure-login", "verify", "wallet",
)

# Path segments that are only suspicious as a whole segment: Mirai-style
# loaders fetch "/i", but as a substring "/i" also matches /index.html and
# /images/.
_SUSPICIOUS_URL_PATH_SEGMENTS: frozenset[str] = frozenset({"i"})

# Pattern-only points never lift a URL above LOW on their own (top of LOW).
_URL_PATTERN_CAP = 20

# Content-type fragments that, together with download-shaped paths, push
# the URL into the "binary distribution" risk bucket.
_BINARY_CONTENT_TYPES: tuple[str, ...] = (
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-sh",
    "application/x-shellscript",
    "application/x-executable",
    "application/vnd.microsoft.portable-executable",
    "application/java-archive",
    "application/zip",
)

# Standard, "uninteresting" web ports — anything else is non-standard and
# slightly increases URL risk.
_STANDARD_URL_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443})

# Provider category strings (substring, case-insensitive) that map to
# malicious / infection / botnet semantics. Used by URL scoring + frontend
# badge surface.
_MALICIOUS_CATEGORY_TOKENS: tuple[str, ...] = (
    "known infection source",
    "malware",
    # phishing AND "phishing and fraud" both reduce to this token.
    "phishing",
    "fraud",
    "malicious",
    "botnet",
    "command and control",
    "c2",
    "exploit",
    "trojan",
    "downloader",
)

# Softer signal — present in many provider category labels but not
# enough on its own to claim "malicious". Used as a confidence /
# multi-signal corroborator, not as a malicious floor trigger.
_SUSPICIOUS_CATEGORY_TOKENS: tuple[str, ...] = (
    "suspicious",
    "newly registered",
    "parked",
    "dynamic dns",
    "anonymizer",
)

# Benign hosts that should NOT be inflated by generic URL pattern rules
# (matched against the *registered* hostname — see ``_url_signals``).
_BENIGN_URL_HOSTS: frozenset[str] = frozenset({
    "github.com", "google.com", "cloudflare.com", "microsoft.com",
    "apple.com", "amazon.com", "wikipedia.org", "youtube.com",
})

# Breakdown fields of the providers other than VirusTotal, with display names
# — used to name the sources a clean VirusTotal verdict disagrees with.
_OTHER_PROVIDER_POINTS: Tuple[Tuple[str, str], ...] = (
    ("abuseipdb", "AbuseIPDB"), ("otx", "AlienVault OTX"), ("shodan", "Shodan"),
    ("crowdsec", "CrowdSec"), ("zerobounce", "ZeroBounce"),
)

# An email domain younger than this (ZeroBounce ``domain_age_days``) is a
# phishing/BEC signal: throwaway lookalike domains are registered days ahead.
_NEW_EMAIL_DOMAIN_DAYS = 30


def _has_verdict(name: str, result: ProviderResult) -> bool:
    """
    True for a successful answer that carries evidence either way.

    VirusTotal can answer for an object no engine has analysed yet
    (``total_engines == 0``), and CrowdSec with the reputation "unknown";
    that is no verdict, not a clean one.
    """
    if not isinstance(result.data, dict) or not result.data:
        return False
    if (result.provider or name) == "VirusTotal":
        try:
            return int(result.data.get("total_engines") or 0) > 0
        except (TypeError, ValueError):
            return False
    if (result.provider or name) == "CrowdSec":
        return result.data.get("reputation") != "unknown"
    return True


# Hash-mode evidence floors. Each entry: (predicate, score_floor, min_level)
# Evaluated top-down; first match wins.
_HASH_FLOORS: Tuple = (
    # (vt_ratio_min, vt_total_min, vt_malicious_min, score_floor, min_level)
    (0.80, 20, 0,   85, RiskLevel.HIGH),
    (0.50, 0, 10,   75, RiskLevel.HIGH),
    (0.20, 0, 5,    55, RiskLevel.MEDIUM),
    (0.0,  0, 10,   55, RiskLevel.MEDIUM),  # 10+ engines, whatever the ratio
)

# Owners of well-known internet-wide research scanners, as AbuseIPDB's
# ``domain`` field names them. Their IPs collect many reports and detections
# without being a threat. The only list; documented in docs/*/scoring.
KNOWN_SCANNER_DOMAINS = ("censys.com", "shadowserver.org", "modat.io")

_NETWORK_TYPES = frozenset({IOCType.IPV4, IOCType.IPV6, IOCType.DOMAIN})


def _network_vt_floor(
    malicious: int, abuse_conf: int, otx_pulses: int, *, is_domain: bool = False
) -> Optional[int]:
    """
    Score floor of an IP / domain by VirusTotal's malicious count, or ``None``.

    OTX pulses corroborate a domain from fewer engines on. Not an IP: clean
    addresses collect many pulses too.
    """
    if is_domain and malicious >= 10 and otx_pulses >= 10:
        return 85
    if is_domain and 5 <= malicious < 10 and otx_pulses >= 5:
        return 60
    if malicious >= 20 and (abuse_conf >= 90 or otx_pulses >= 10):
        return 85
    if malicious >= 10:
        return 70 if abuse_conf >= 90 else 60
    return 35 if malicious >= 5 else None


def _known_scanner(abuseipdb: Optional[ProviderResult]) -> Optional[str]:
    """
    The scanner domain AbuseIPDB names as the IP's owner, or ``None``.

    Only ``domain`` counts (an exact match or a real subdomain): reverse DNS
    is set by whoever controls the IP, so it could be used to dodge a floor.
    """
    if not abuseipdb or not abuseipdb.is_success() or not isinstance(abuseipdb.data, dict):
        return None
    domain = abuseipdb.data.get("domain")
    if not isinstance(domain, str):
        return None
    domain = domain.strip().lower().rstrip(".")
    return next(
        (d for d in KNOWN_SCANNER_DOMAINS if domain == d or domain.endswith("." + d)), None
    )


def _flag(result: Optional[ProviderResult], key: str) -> bool:
    """True when a successful answer carries ``key: True``."""
    return bool(
        result and result.is_success() and isinstance(result.data, dict)
        and result.data.get(key) is True
    )


#: Provisional: the accuracy regression decides the final points.
_CROWDSEC_POINTS: Dict[str, int] = {"malicious": 10, "suspicious": 3}
# How the reason names CrowdSec's reputation; the data points keep the raw value.
_CROWDSEC_REPUTATION_TR = {
    "malicious": "zararlı", "suspicious": "şüpheli", "safe": "güvenli", "benign": "zararsız",
}


def crowdsec_vouches(data: Dict[str, Any]) -> bool:
    """
    True when CrowdSec calls the IP harmless: reputation safe / benign, or a
    ``false_positives`` tag (CDN, search engine, public DNS ...), which it
    says must not be treated as malicious whatever the reputation is.
    """
    return data.get("reputation") in ("safe", "benign") or bool(data.get("false_positives"))


def _crowdsec_vouches(result: Optional[ProviderResult]) -> bool:
    return bool(
        result and result.is_success() and isinstance(result.data, dict)
        and crowdsec_vouches(result.data)
    )


def _crowdsec_malicious(result: Optional[ProviderResult]) -> bool:
    """Independent of the points, whose weight is still to be set."""
    return bool(
        result and result.is_success() and isinstance(result.data, dict)
        and result.data.get("reputation") == "malicious" and not crowdsec_vouches(result.data)
    )


class RiskScorer:
    """
    Compute a deterministic risk score from enrichment provider data.

    Usage::

        scorer = RiskScorer()
        risk = scorer.score(provider_results)
        # Hash-mode calibration kicks in when ioc_type is provided:
        risk = scorer.score(provider_results, ioc_value=..., ioc_type=IOCType.SHA256)
    """

    def score(
        self,
        provider_results: Dict[str, ProviderResult],
        ioc_value: Optional[str] = None,
        ioc_type: Optional[IOCType] = None,
    ) -> RiskScore:
        """
        Compute the final risk score.

        Args:
            provider_results: Mapping of provider name → ProviderResult.
            ioc_value:        Optional raw IOC string. When provided together
                              with a hash ``ioc_type``, enables the EICAR
                              test-file recognition path.
            ioc_type:         Optional IOC type. When set to a hash type the
                              scorer applies the hash-mode evidence floor.

        Returns:
            :class:`RiskScore` with numeric score, level, breakdown,
            human-readable reasons, active data points, detection_confidence,
            and (for hash IOCs) evidence_strength + test-file metadata.
        """
        breakdown = ScoreBreakdown()
        reasons: list[str] = []
        active_data_points: list[str] = []

        # Process each provider independently
        breakdown.virustotal, vt_reasons, vt_points = self._score_virustotal(
            provider_results.get("VirusTotal")
        )
        breakdown.abuseipdb, abuse_reasons, abuse_points = self._score_abuseipdb(
            provider_results.get("AbuseIPDB")
        )
        breakdown.otx, otx_reasons, otx_points = self._score_otx(
            provider_results.get("AlienVault OTX")
        )
        breakdown.shodan, shodan_reasons, shodan_points = self._score_shodan(
            provider_results.get("Shodan")
        )
        breakdown.crowdsec, cs_reasons, cs_points = self._score_crowdsec(
            provider_results.get("CrowdSec")
        )
        breakdown.zerobounce, zb_reasons, zb_points = self._score_zerobounce(
            provider_results.get("ZeroBounce")
        )

        # A VirusTotal answer without detections is part of the explanation
        # too: "no verdict" is not "clean", and a clean verdict that other
        # providers contradict says so instead of disappearing.
        vt_note = self._virustotal_verdict_note(
            provider_results.get("VirusTotal"), breakdown
        )
        if vt_note:
            vt_reasons = [vt_note] + vt_reasons

        reasons = vt_reasons + abuse_reasons + otx_reasons + shodan_reasons + cs_reasons + zb_reasons
        active_data_points = vt_points + abuse_points + otx_points + shodan_points + cs_points + zb_points

        total = breakdown.total()
        # Every non-provider point is itemised here so that
        # breakdown.total() + sum(adjustments) == final score.
        adjustments: List[ScoreAdjustment] = []
        evidence_status, provider_coverage, unavailable = self._evidence_coverage(
            provider_results
        )

        # Extract structured signal facts for floor + confidence calibration.
        vt_ratio, vt_malicious, vt_total = self._extract_vt_signal(
            provider_results.get("VirusTotal")
        )
        vt_suspicious = self._extract_vt_suspicious(
            provider_results.get("VirusTotal")
        )
        otx_pulses = self._extract_otx_pulses(provider_results.get("AlienVault OTX"))
        abuse_conf = self._extract_abuse_confidence(provider_results.get("AbuseIPDB"))
        crowdsec_malicious = _crowdsec_malicious(provider_results.get("CrowdSec"))

        # URL signal extraction (always runs when value is a URL — the floor
        # logic itself guards against benign-host inflation).
        is_url = ioc_type == IOCType.URL if ioc_type else False
        url_sig: Dict[str, Any] = (
            self._url_signals(ioc_value) if is_url else {
                "tokens": [], "host": None,
                "is_ip_based_url": False, "url_has_nonstandard_port": False,
                "suspicious_extension": None, "suspicious_path": False,
                "is_plain_http": False, "is_benign_host": False,
            }
        )
        suspicious_categories = (
            self._extract_suspicious_categories(provider_results) if is_url else []
        )
        soft_categories = (
            self._extract_soft_categories(provider_results) if is_url else []
        )
        vt_url_extras = (
            self._extract_vt_url_extras(provider_results.get("VirusTotal"))
            if is_url else {"status": None, "content_type": None, "tags": []}
        )

        # Hash-mode floor — only applied when the caller passes a hash type.
        floor_applied: Optional[int] = None
        floor_reason: Optional[str] = None
        is_hash = ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256) if ioc_type else False

        if is_hash:
            for ratio_min, total_min, mal_min, floor, _min_level in _HASH_FLOORS:
                ratio_ok = vt_ratio is not None and vt_ratio >= ratio_min
                total_ok = vt_total is None or vt_total >= total_min
                mal_ok = vt_malicious is None or vt_malicious >= mal_min
                if ratio_ok and total_ok and mal_ok:
                    floor_applied = floor
                    floor_reason = (
                        f"Hash floor: VT oranı {vt_ratio:.2f} "
                        f"({vt_malicious}/{vt_total}) → skor tabanı {floor}."
                    )
                    break

            # Cross-provider corroboration boost — strong VT + meaningful OTX.
            strong_vt = vt_ratio is not None and vt_ratio >= 0.80 and (vt_total or 0) >= 20
            if strong_vt and otx_pulses >= 25:
                floor_applied = max(floor_applied or 0, 90)
                floor_reason = (
                    f"Provider'lar arası doğrulama: güçlü VT + OTX pulse={otx_pulses} → skor tabanı 90."
                )
            elif strong_vt and otx_pulses >= 10:
                floor_applied = max(floor_applied or 0, 85)
                floor_reason = (
                    f"Provider'lar arası doğrulama: güçlü VT + OTX pulse={otx_pulses} → skor tabanı 85."
                )

            if floor_applied is not None and floor_applied > total:
                adjustments.append(ScoreAdjustment(
                    key="hash_evidence_floor",
                    label="Hash evidence floor (VirusTotal detection oranı)",
                    points=min(100, floor_applied) - total,
                ))
                total = min(100, floor_applied)
                if floor_reason:
                    reasons.append(floor_reason)

        # IP / domain floor. Tor exit nodes keep their provider score (shared
        # infrastructure); an IP a trusted source vouches for goes to a human.
        network_floor: Optional[int] = None
        review_cause: Optional[str] = None
        if ioc_type in _NETWORK_TYPES and not _flag(provider_results.get("AbuseIPDB"), "is_tor"):
            network_floor = _network_vt_floor(
                vt_malicious or 0, abuse_conf, otx_pulses,
                is_domain=ioc_type == IOCType.DOMAIN,
            )
            trusted_by = [
                label for label, vouches in (
                    ("CrowdSec", _crowdsec_vouches(provider_results.get("CrowdSec"))),
                    ("AbuseIPDB whitelist",
                     _flag(provider_results.get("AbuseIPDB"), "is_whitelisted")),
                ) if vouches
            ]
            scanner = _known_scanner(provider_results.get("AbuseIPDB"))
            if network_floor is not None and scanner:
                reasons.append(
                    f"Bilinen internet tarayıcısı ({scanner}, AbuseIPDB domain): "
                    f"{vt_malicious} VT engine için {network_floor} puanlık taban bu "
                    "yüzden uygulanmadı — insan incelemesi gerekli."
                )
            if network_floor is not None and trusted_by:
                reasons.append(
                    f"Çelişkili kanıt: {vt_malicious} VT engine malicious diyor, "
                    f"{' ve '.join(trusted_by)} güvenilir diyor — insan incelemesi gerekli."
                )
            if network_floor is not None and (scanner or trusted_by):
                network_floor = None
                review_cause = "conflict" if trusted_by else "scanner"
        network_floor_applied = network_floor is not None and network_floor > total
        if network_floor_applied:
            adjustments.append(ScoreAdjustment(
                key="network_vt_floor",
                label="IP/domain evidence floor (VirusTotal detection sayısı)",
                points=network_floor - total,
            ))
            total = network_floor
            # Name OTX when the floor would be lower without it.
            without_otx = _network_vt_floor(vt_malicious or 0, abuse_conf, 0)
            otx_part = f" ve {otx_pulses} OTX pulse" if network_floor != without_otx else ""
            reasons.append(
                f"IP/domain floor: {vt_malicious} VT engine malicious{otx_part} "
                f"→ skor tabanı {network_floor}."
            )

        # URL-mode calibration. Pattern-only escalation is bounded; the high
        # floors require provider corroboration (VT / OTX / category labels).
        url_applied_signals: List[str] = []
        if is_url:
            (
                url_extra, url_floor, url_reasons, url_points,
                url_applied_signals, url_items,
            ) = self._apply_url_floors(
                url_sig=url_sig,
                suspicious_categories=suspicious_categories,
                soft_categories=soft_categories,
                vt_url_extras=vt_url_extras,
                vt_ratio=vt_ratio,
                vt_malicious=vt_malicious,
                vt_suspicious=vt_suspicious,
                vt_total=vt_total,
                otx_pulses=otx_pulses,
                current_total=total,
            )
            adjustments.extend(url_items)
            raw_total = total + url_extra
            if url_extra:
                total = min(100, raw_total)
            if raw_total > 100:
                adjustments.append(ScoreAdjustment(
                    key="score_cap_100",
                    label="100 puan üst sınırı",
                    points=100 - raw_total,
                ))
            if url_floor and url_floor > total:
                adjustments.append(ScoreAdjustment(
                    key="url_score_floor",
                    label="URL deterministic floor (doğrulanmış sinyal tabanı)",
                    points=min(100, url_floor) - total,
                ))
                total = min(100, url_floor)
            reasons.extend(url_reasons)
            active_data_points.extend(url_points)

        # Final cap
        total = min(100, max(0, int(total)))
        level = RiskLevel.from_score(total)

        # Evidence strength bucket — qualitative summary for AI/UI consumers.
        evidence_strength = self._evidence_strength(
            vt_ratio=vt_ratio,
            vt_total=vt_total,
            vt_malicious=vt_malicious,
            otx_pulses=otx_pulses,
            abuse_conf=abuse_conf,
            crowdsec_malicious=crowdsec_malicious,
        )

        # Quality-weighted detection_confidence (replaces simple respond-count).
        detection_confidence = self._detection_confidence(
            vt_ratio=vt_ratio,
            vt_total=vt_total,
            vt_malicious=vt_malicious,
            otx_pulses=otx_pulses,
            abuse_conf=abuse_conf,
            crowdsec_malicious=crowdsec_malicious,
            provider_results=provider_results,
            is_url=is_url,
            url_sig=url_sig,
            suspicious_categories=suspicious_categories,
        )

        # A verdict lifted by the IP / domain floor rests on many engines, which
        # the ratio-based buckets above would still call weak evidence.
        if network_floor is not None and network_floor >= 60:
            if network_floor >= 70:
                if evidence_strength != "very_strong":
                    evidence_strength = "strong"
            elif evidence_strength in ("none", "weak"):
                evidence_strength = "moderate"
            detection_confidence = round(min(0.95, detection_confidence + 0.35), 2)

        # A hash or URL no VirusTotal engine has judged is unknown, not low risk:
        # the only other source for them (OTX) reports mentions, not verdicts.
        vt_judged = bool(vt_total)
        if (is_hash or is_url) and not vt_judged and level == RiskLevel.LOW:
            evidence_status = "insufficient_data"
        # "Suspicious" engines, AbuseIPDB reports or a CrowdSec finding can be too weak to raise the
        # level, but then nobody may be told that no threat is known.
        adverse_signal = (
            bool(vt_suspicious)
            or abuse_conf > 0 or breakdown.abuseipdb > 0 or breakdown.crowdsec > 0
        )
        no_known_threat = (
            level == RiskLevel.LOW and vt_judged and not vt_malicious
            and not adverse_signal
            and evidence_status != "insufficient_data"
        )

        # EICAR / known-test-file handling — overlay on top of the score.
        test_family = known_test_file_family(ioc_value) if is_hash else None
        is_known_test = test_family is not None
        operational_note: Optional[str] = None
        if is_known_test:
            operational_note = (
                f"This is the {test_family} anti-malware test file. "
                "It is safe by design and is widely used to validate AV/EDR "
                "detection pipelines. High VirusTotal detection counts here "
                "indicate working detection — not an active threat."
            )
            # We deliberately KEEP the high score so the breakdown still
            # reflects what providers reported. The operational_risk_note +
            # is_known_test_file flag let the AI/UI re-frame the verdict.
            # Detection confidence is high because this is a known sample.
            detection_confidence = max(detection_confidence, 0.95)
            evidence_strength = evidence_strength or "very_strong"
            reasons.append(
                f"{test_family} test dosyası tanındı — detection doğrulama örneği olarak değerlendirin."
            )

        log.debug(
            "Risk score: %d (%s) — VT:%d ABUSE:%d OTX:%d SHODAN:%d CS:%d ZB:%d "
            "det_conf:%.2f strength:%s test_file:%s",
            total, level.value,
            breakdown.virustotal, breakdown.abuseipdb, breakdown.otx,
            breakdown.shodan, breakdown.crowdsec, breakdown.zerobounce,
            detection_confidence, evidence_strength, bool(is_known_test),
        )

        # Promote URL evidence_strength when corroborated by category/VT —
        # the AI prompt relies on this label to suppress "weak evidence"
        # language for confirmed payload URLs.
        if is_url and evidence_strength in (None, "none", "weak"):
            has_known_infection = "known infection source" in suspicious_categories
            has_phishing = any(
                t in suspicious_categories for t in ("phishing", "fraud")
            )
            has_pattern = bool(url_sig.get("tokens")) and not url_sig.get("is_benign_host")
            has_soft = bool(soft_categories)
            vt_mal_ok = (vt_malicious or 0) >= 5
            vt_mal_solid = (vt_malicious or 0) >= 10
            if has_known_infection and vt_mal_ok:
                evidence_strength = "strong"
            elif has_phishing and vt_mal_solid:
                evidence_strength = "strong"
            elif has_phishing and vt_mal_ok and otx_pulses >= 1:
                # Multi-signal moderate — explicitly NOT "weak" or "single
                # source": phishing category + VT corroboration + OTX pulse.
                evidence_strength = "moderate"
            elif (
                has_pattern and ((vt_malicious or 0) >= 5 or has_known_infection)
            ):
                evidence_strength = "moderate"
            elif vt_mal_solid and has_soft:
                # VT ≥10 + suspicious/newly-registered category but no
                # phishing label: still corroborated, surface as moderate.
                evidence_strength = "moderate"

        # Calibration note: surfaced when the final score is higher than the
        # raw per-provider envelope (so the UI can explain the delta).
        provider_envelope_total = breakdown.total()
        calibration_note: Optional[str] = None
        applied_floors_out: List[str] = list(
            dict.fromkeys(url_applied_signals)
        )
        if is_hash and (floor_applied or 0) > provider_envelope_total:
            applied_floors_out.append("hash_evidence_floor")
        if network_floor_applied:
            applied_floors_out.append("network_vt_floor")
        if total > provider_envelope_total and (
            applied_floors_out or is_hash or is_url
        ):
            calibration_note = (
                f"Final score {total}/100, provider katkılarının toplamı "
                f"({provider_envelope_total} puan) üzerine deterministic "
                "scoring kuralları (VT detection floor, category boost, "
                "download/binary content signal, OTX corroboration vb.) "
                "uygulanarak hesaplanmıştır."
            )

        return RiskScore(
            score=total,
            level=level,
            breakdown=breakdown,
            reasons=reasons,
            active_data_points=active_data_points,
            detection_confidence=detection_confidence,
            evidence_strength=evidence_strength,
            is_known_test_file=is_known_test,
            test_file_family=test_family,
            operational_risk_note=operational_note,
            vt_detection_ratio=round(vt_ratio, 4) if vt_ratio is not None else None,
            url_pattern_signals=(
                list(url_sig.get("tokens") or []) if is_url else []
            ),
            suspicious_categories=list(suspicious_categories),
            applied_floors=applied_floors_out,
            calibration_note=calibration_note,
            score_adjustments=adjustments,
            evidence_status=evidence_status,
            provider_coverage=provider_coverage,
            unavailable_providers=unavailable,
            requires_human_review=review_cause is not None,
            review_cause=review_cause,
            no_known_threat=no_known_threat,
        )

    @staticmethod
    def _evidence_coverage(
        provider_results: Dict[str, ProviderResult],
    ) -> tuple[str, Dict[str, int], List[str]]:
        """
        Summarise which providers actually contributed evidence.

        Failed providers (HTTP 4xx/5xx, timeout, rate limit) never add or
        subtract risk points; this only reports *coverage* so a 0/100 score
        without any usable answer is not mistaken for a clean verdict.
        Returns ``(evidence_status, counts, unavailable_provider_names)``.
        """
        counts = {"queried": 0, "responded": 0, "failed": 0, "not_found": 0}
        unavailable: List[str] = []
        for name, res in provider_results.items():
            if not res or res.status == ProviderStatus.UNSUPPORTED:
                continue
            counts["queried"] += 1
            if res.status == ProviderStatus.SUCCESS and _has_verdict(name, res):
                counts["responded"] += 1
            elif res.status in (ProviderStatus.SUCCESS, ProviderStatus.NOT_FOUND):
                # Answered with nothing to judge (unknown IOC, or an object no
                # engine has analysed): no evidence either way.
                counts["not_found"] += 1
            else:
                counts["failed"] += 1
                unavailable.append(res.provider or name)

        if counts["responded"] == 0:
            status = "insufficient_data"
        elif counts["failed"] > 0:
            status = "partial"
        else:
            status = "complete"
        return status, counts, unavailable

    def _virustotal_verdict_note(
        self, result: ProviderResult | None, breakdown: ScoreBreakdown
    ) -> Optional[str]:
        """
        Explain a VirusTotal answer that has no detection: "no verdict" when
        no engine produced a result, "0/N" when the engines found nothing —
        naming the providers that point the other way, if any. ``None`` when
        VirusTotal did not answer or detected something (already a reason).
        """
        if not result or not result.is_success():
            return None
        _, malicious, total = self._extract_vt_signal(result)
        if not total:
            return (
                "VirusTotal: bu IOC için engine sonucu yok — verdict yok; "
                "bu, temiz sonuç anlamına gelmez."
            )
        if malicious or self._extract_vt_suspicious(result):
            return None
        disagreeing = [
            label for field, label in _OTHER_PROVIDER_POINTS
            if getattr(breakdown, field) > 0
        ]
        if disagreeing:
            return (
                f"VirusTotal: 0/{total} engine malicious olarak işaretledi — "
                f"şu provider'larla çelişiyor: {', '.join(disagreeing)}."
            )
        return f"VirusTotal: 0/{total} engine malicious olarak işaretledi."

    # ------------------------------------------------------------------
    # Per-provider scoring methods
    # ------------------------------------------------------------------

    def _score_virustotal(
        self, result: ProviderResult | None
    ) -> tuple[int, list[str], list[str]]:
        """VirusTotal: up to 35 points based on detection ratio."""
        if not result or not result.is_success() or not result.data:
            return 0, [], []

        data = result.data
        malicious = data.get("malicious_count", 0)
        total = data.get("total_engines", 0)
        suspicious = data.get("suspicious_count", 0)

        if total == 0:
            return 0, [], []

        ratio = malicious / total
        points = int(ratio * 35)

        sus_bonus = min(5, int((suspicious / total) * 10))
        points = min(35, points + sus_bonus)

        reasons: list[str] = []
        active: list[str] = []
        if malicious > 0:
            reasons.append(f"VirusTotal: {malicious}/{total} engine malicious olarak işaretledi.")
            active.append(f"VT.malicious_count={malicious}")
        if suspicious > 0:
            reasons.append(f"VirusTotal: {suspicious}/{total} engine suspicious olarak işaretledi.")
            active.append(f"VT.suspicious_count={suspicious}")

        return points, reasons, active

    def _score_abuseipdb(
        self, result: ProviderResult | None
    ) -> tuple[int, list[str], list[str]]:
        """AbuseIPDB: up to 25 points based on abuse confidence score."""
        if not result or not result.is_success() or not result.data:
            return 0, [], []

        data = result.data
        confidence = data.get("abuse_confidence_score", 0)
        total_reports = data.get("total_reports", 0)
        is_tor = data.get("is_tor", False)

        points = int(confidence * 0.25)

        reasons: list[str] = []
        active: list[str] = []
        if confidence > 0:
            reasons.append(f"AbuseIPDB: abuse confidence %{confidence}, {total_reports} rapor.")
            active.append(f"AbuseIPDB.abuse_confidence_score={confidence}")
            active.append(f"AbuseIPDB.total_reports={total_reports}")
        if is_tor:
            points = min(25, points + 5)
            reasons.append("AbuseIPDB: IP bilinen bir Tor exit node.")
            active.append("AbuseIPDB.is_tor=True")

        return min(25, points), reasons, active

    def _score_otx(
        self, result: ProviderResult | None
    ) -> tuple[int, list[str], list[str]]:
        """AlienVault OTX: up to 15 points based on pulse count."""
        if not result or not result.is_success() or not result.data:
            return 0, [], []

        pulse_count = result.data.get("pulse_count", 0)

        if pulse_count == 0:
            return 0, [], []
        if pulse_count <= 2:
            points = 5
        elif pulse_count <= 5:
            points = 9
        elif pulse_count <= 10:
            points = 12
        else:
            points = 15

        return (
            points,
            [f"OTX: {pulse_count} threat pulse ile ilişkili."],
            [f"OTX.pulse_count={pulse_count}"],
        )

    def _score_shodan(
        self, result: ProviderResult | None
    ) -> tuple[int, list[str], list[str]]:
        """Shodan: up to 10 points based on exposed services and CVEs."""
        if not result or not result.is_success() or not result.data:
            return 0, [], []

        data = result.data
        ports: list[int] = data.get("ports", [])
        vulns: list[str] = data.get("vulns", [])

        points = 0
        reasons: list[str] = []
        active: list[str] = []

        risky_ports = [p for p in ports if p in _HIGH_RISK_PORTS]
        if risky_ports:
            points += min(5, len(risky_ports) * 2)
            reasons.append(
                f"Shodan: internete açık {len(risky_ports)} yüksek riskli port "
                f"({', '.join(map(str, risky_ports[:5]))})."
            )
            active.append(f"Shodan.risky_ports={risky_ports[:5]}")

        if vulns:
            cve_points = min(5, len(vulns) * 2)
            points += cve_points
            reasons.append(f"Shodan: ilişkili {len(vulns)} CVE ({', '.join(vulns[:3])}).")
            active.append(f"Shodan.vulns={vulns[:3]}")

        return min(10, points), reasons, active

    def _score_crowdsec(
        self, result: ProviderResult | None
    ) -> tuple[int, list[str], list[str]]:
        """CrowdSec: up to 10 points from the reputation."""
        if not result or not result.is_success() or not result.data:
            return 0, [], []

        data = result.data
        reputation = data.get("reputation")
        tags = [
            str(item.get("label") or item.get("name"))
            for item in data.get("false_positives") or [] if isinstance(item, dict)
        ]
        if tags:
            return 0, [
                f"CrowdSec: IP bilinen zararsız bir servise ait (false positive: {', '.join(tags[:3])})."
            ], ["CrowdSec.false_positives"]
        if crowdsec_vouches(data):
            return 0, [f"CrowdSec: IP {_CROWDSEC_REPUTATION_TR[reputation]} olarak sınıflandırıldı."], [
                f"CrowdSec.reputation={reputation}"
            ]
        points = _CROWDSEC_POINTS.get(reputation, 0)
        if points:
            return points, [f"CrowdSec: IP {_CROWDSEC_REPUTATION_TR[reputation]} olarak sınıflandırıldı."], [
                f"CrowdSec.reputation={reputation}"
            ]
        return 0, [], []

    def _score_zerobounce(
        self, result: ProviderResult | None
    ) -> tuple[int, list[str], list[str]]:
        """
        ZeroBounce: up to 5 points from abuse-related validation verdicts.

        Deliverability alone (invalid, catch-all, unknown, role_based) is not
        a threat signal and scores nothing; it stays visible as provider data.
        """
        if not result or not result.is_success() or not result.data:
            return 0, [], []

        data = result.data
        status = data.get("status")
        sub_status = data.get("sub_status")
        points = 0
        reasons: list[str] = []
        active: list[str] = []

        if sub_status == "toxic":
            points += 3
            reasons.append("ZeroBounce: toxic adres — abuse/spam ile biliniyor veya bot tarafından oluşturulmuş.")
            active.append("ZeroBounce.sub_status=toxic")
        if status == "spamtrap":
            points += 2
            reasons.append("ZeroBounce: adresin spam trap olduğu düşünülüyor.")
            active.append("ZeroBounce.status=spamtrap")
        if status == "abuse":
            points += 1
            reasons.append("ZeroBounce: adres, bilinen bir abuse/şikâyet kaynağına ait.")
            active.append("ZeroBounce.status=abuse")
        if sub_status == "disposable":
            points += 1
            reasons.append("ZeroBounce: tek kullanımlık (disposable) e-posta adresi.")
            active.append("ZeroBounce.sub_status=disposable")
        age = data.get("domain_age_days")
        if isinstance(age, int) and not isinstance(age, bool) and age < _NEW_EMAIL_DOMAIN_DAYS:
            points += 1
            reasons.append(f"ZeroBounce: e-posta domain'i yalnızca {age} günlük.")
            active.append(f"ZeroBounce.domain_age_days={age}")

        return min(5, points), reasons, active

    # ------------------------------------------------------------------
    # Structured signal extraction (no scoring side-effects)
    # ------------------------------------------------------------------

    def _extract_vt_signal(
        self, result: ProviderResult | None
    ) -> tuple[Optional[float], Optional[int], Optional[int]]:
        """Return (ratio, malicious_count, total_engines) or (None,None,None)."""
        if not result or not result.is_success() or not result.data:
            return None, None, None
        try:
            malicious = int(result.data.get("malicious_count", 0) or 0)
            total = int(result.data.get("total_engines", 0) or 0)
        except (TypeError, ValueError):
            return None, None, None
        if total <= 0:
            return None, malicious, total
        return malicious / total, malicious, total

    def _extract_vt_suspicious(self, result: ProviderResult | None) -> int:
        if not result or not result.is_success() or not result.data:
            return 0
        try:
            return int(result.data.get("suspicious_count", 0) or 0)
        except (TypeError, ValueError):
            return 0

    def _extract_otx_pulses(self, result: ProviderResult | None) -> int:
        if not result or not result.is_success() or not result.data:
            return 0
        try:
            return int(result.data.get("pulse_count", 0) or 0)
        except (TypeError, ValueError):
            return 0

    def _extract_abuse_confidence(self, result: ProviderResult | None) -> int:
        if not result or not result.is_success() or not result.data:
            return 0
        try:
            return int(result.data.get("abuse_confidence_score", 0) or 0)
        except (TypeError, ValueError):
            return 0

    # ------------------------------------------------------------------
    # URL signal extraction (pattern + provider categories)
    # ------------------------------------------------------------------

    def _url_signals(self, ioc_value: Optional[str]) -> Dict[str, Any]:
        """
        Parse a URL IOC and return a structured set of pattern signals.

        The returned dict is purely descriptive — it never mutates state.
        Scoring decisions live in ``_apply_url_floors``. Returned keys:

            tokens: list[str]            -- canonical signal tokens
                                            (ip_based_url, non_standard_port,
                                            script_payload, suspicious_path,
                                            plain_http_ip, short_exec_path,
                                            benign_host)
            host:                         hostname (lowercased, no port)
            is_ip_based_url: bool
            url_has_nonstandard_port: bool
            suspicious_extension: str|None
            suspicious_path: bool
            is_plain_http: bool
            is_benign_host: bool
        """
        out: Dict[str, Any] = {
            "tokens": [],
            "host": None,
            "path_lower": "",
            "is_ip_based_url": False,
            "url_has_nonstandard_port": False,
            "suspicious_extension": None,
            "suspicious_path": False,
            "is_plain_http": False,
            "is_benign_host": False,
        }
        if not ioc_value or not isinstance(ioc_value, str):
            return out

        # urlparse tolerates almost anything; we still defend with try/except.
        try:
            parsed = urlparse(ioc_value.strip())
        except (ValueError, TypeError):
            return out

        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        out["host"] = host or None

        if not host and not path:
            return out

        # Benign-host short-circuit (still record other signals for context,
        # but mark the host so the floor logic can refuse to inflate it).
        if host in _BENIGN_URL_HOSTS or any(
            host.endswith("." + b) for b in _BENIGN_URL_HOSTS
        ):
            out["is_benign_host"] = True
            out["tokens"].append("benign_host")

        # IP-based URL? (IPv4 or bracketed IPv6)
        if host:
            candidate = host
            if candidate.startswith("[") and candidate.endswith("]"):
                candidate = candidate[1:-1]
            try:
                ipaddress.ip_address(candidate)
                out["is_ip_based_url"] = True
                out["tokens"].append("ip_based_url")
            except ValueError:
                pass

        # Non-standard port
        port: Optional[int] = None
        try:
            port = parsed.port  # may raise on malformed
        except (ValueError, TypeError):
            port = None
        if port is not None and port not in _STANDARD_URL_PORTS:
            out["url_has_nonstandard_port"] = True
            out["tokens"].append("non_standard_port")

        # Suspicious extension
        path_lower = path.lower()
        out["path_lower"] = path_lower
        for ext in _SUSPICIOUS_URL_EXTENSIONS:
            if path_lower.endswith(ext):
                out["suspicious_extension"] = ext
                out["tokens"].append("script_payload")
                break

        # Suspicious path/filename tokens
        segments = [s for s in path_lower.split("/") if s]
        if any(tok in path_lower for tok in _SUSPICIOUS_URL_PATH_TOKENS) or any(
            seg in _SUSPICIOUS_URL_PATH_SEGMENTS for seg in segments
        ):
            out["suspicious_path"] = True
            if "suspicious_path" not in out["tokens"]:
                out["tokens"].append("suspicious_path")

        # Plain HTTP + IP host
        if scheme == "http" and out["is_ip_based_url"]:
            out["is_plain_http"] = True
            out["tokens"].append("plain_http_ip")

        # Short executable-looking path: e.g. /i, /bin.sh — covered by
        # script_payload + suspicious_path, but record explicitly when path
        # length is small and we already saw a payload token.
        if path and len(path) <= 8 and (
            out["suspicious_extension"] or out["suspicious_path"]
        ):
            out["tokens"].append("short_exec_path")

        return out

    def _extract_suspicious_categories(
        self, results: Dict[str, ProviderResult]
    ) -> List[str]:
        """
        Walk provider category fields and return canonical malicious tokens.

        Currently inspects VirusTotal's ``categories`` (a ``{vendor: label}``
        dict) and AbuseIPDB's ``categories`` (list of integers — left
        untouched, no semantic mapping done here). The returned list is
        deduplicated, lowercased, and capped to keep DTOs small.
        """
        hits: List[str] = []
        seen: set[str] = set()

        vt = results.get("VirusTotal")
        if vt and vt.is_success() and isinstance(vt.data, dict):
            raw = vt.data.get("categories") or {}
            values: List[str] = []
            if isinstance(raw, dict):
                values = [str(v) for v in raw.values() if v is not None]
            elif isinstance(raw, list):
                values = [str(v) for v in raw if isinstance(v, (str, bytes))]

            for label in values:
                norm = label.strip().lower()
                for token in _MALICIOUS_CATEGORY_TOKENS:
                    if token in norm and token not in seen:
                        seen.add(token)
                        hits.append(token)
                        break

        return hits[:8]

    def _extract_soft_categories(
        self, results: Dict[str, ProviderResult]
    ) -> List[str]:
        """
        Like :meth:`_extract_suspicious_categories` but for the *softer*
        category tokens (suspicious, newly registered, parked, dynamic dns,
        anonymizer). These do not trigger malicious floors but lift
        evidence_strength when corroborated by VT/OTX signal.
        """
        hits: List[str] = []
        seen: set[str] = set()

        vt = results.get("VirusTotal")
        if vt and vt.is_success() and isinstance(vt.data, dict):
            raw = vt.data.get("categories") or {}
            values: List[str] = []
            if isinstance(raw, dict):
                values = [str(v) for v in raw.values() if v is not None]
            elif isinstance(raw, list):
                values = [str(v) for v in raw if isinstance(v, (str, bytes))]
            for label in values:
                norm = label.strip().lower()
                for token in _SUSPICIOUS_CATEGORY_TOKENS:
                    if token in norm and token not in seen:
                        seen.add(token)
                        hits.append(token)
                        break

        return hits[:8]

    def _extract_vt_url_extras(
        self, result: ProviderResult | None
    ) -> Dict[str, Any]:
        """Pull URL-only VT fields (status, content_type, tags)."""
        out: Dict[str, Any] = {
            "status": None, "content_type": None, "tags": []
        }
        if not result or not result.is_success() or not isinstance(result.data, dict):
            return out
        status = result.data.get("status")
        if isinstance(status, (int, float)):
            out["status"] = int(status)
        ct = result.data.get("content_type")
        if isinstance(ct, str):
            out["content_type"] = ct.lower()
        tags = result.data.get("tags") or []
        if isinstance(tags, list):
            out["tags"] = [
                str(t).lower() for t in tags if isinstance(t, (str, bytes))
            ][:20]
        return out

    # ------------------------------------------------------------------
    # URL scoring calibration
    # ------------------------------------------------------------------

    def _apply_url_floors(
        self,
        *,
        url_sig: Dict[str, Any],
        suspicious_categories: List[str],
        soft_categories: List[str] | None = None,
        vt_url_extras: Dict[str, Any] | None = None,
        vt_ratio: Optional[float],
        vt_malicious: Optional[int],
        vt_suspicious: int = 0,
        vt_total: Optional[int],
        otx_pulses: int,
        current_total: int,
    ) -> tuple[int, int, List[str], List[str], List[str], List[ScoreAdjustment]]:
        """
        Compute URL-mode score adjustments.

        Returns ``(extra_points, floor, reasons, active_points,
        applied_signals, items)`` — ``items`` itemises ``extra_points``:

            extra_points   bounded additive points from pattern signals
                           (capped — never lifts above LOW on its own)
                           plus provider-grounded category / VT / OTX lifts.
            floor          minimum-score lift triggered by corroborated
                           cross-signals (pattern + VT/category/OTX).
                           ``0`` when no floor applies.
            reasons        human-readable strings explaining each lift.
            active_points  audit-trail tokens (e.g. URL.ip_based_url=True).

        Benign hosts (github.com etc.) suppress pattern-driven signals and
        floors only. Provider-grounded lifts and floors (VirusTotal
        detections, malicious categories, OTX corroborating them) apply on
        every host: an allow-listed domain can still serve a phishing form or
        a payload.
        """
        extra = 0
        floor = 0
        reasons: List[str] = []
        active: List[str] = []
        applied_signals: List[str] = []
        items: List[ScoreAdjustment] = []

        is_benign = bool(url_sig.get("is_benign_host"))

        # Provider-evidence shortcuts.
        vt_mal = vt_malicious or 0
        vt_sus = vt_suspicious or 0
        vt_tot = vt_total or 0
        ratio = vt_ratio if vt_ratio is not None else 0.0
        soft_cats = soft_categories or []
        vt_extras = vt_url_extras or {}
        content_type = (vt_extras.get("content_type") or "").lower()
        http_status = vt_extras.get("status")
        vt_tags = [str(t).lower() for t in (vt_extras.get("tags") or [])]

        has_known_infection = "known infection source" in suspicious_categories
        has_malware_cat = any(
            t in suspicious_categories
            for t in ("malware", "trojan", "botnet",
                      "command and control", "c2", "exploit", "downloader")
        )
        has_phishing_cat = any(
            t in suspicious_categories for t in ("phishing", "fraud")
        )
        # Soft signals — useful for evidence_strength + confidence, not
        # for hard floors on their own.
        has_soft_signal = bool(soft_cats)
        is_newly_registered = "newly registered" in soft_cats
        binary_ct = any(b in content_type for b in _BINARY_CONTENT_TYPES) if content_type else False
        download_path = bool(url_sig.get("suspicious_path")) and any(
            tok in (url_sig.get("host") or "")
            or tok in ""  # placeholder, real check below
            for tok in ()
        )
        # download-shaped path detected by URL parser
        download_shape = bool(url_sig.get("suspicious_path")) and (
            "download" in (url_sig.get("path_lower") or "")
            or any(
                tok in (url_sig.get("path_lower") or "")
                for tok in ("download.php", "/download", "get.php")
            )
        )

        # When phishing/fraud category already fired we damp the download
        # band to avoid double-counting the same operational signal.
        download_damping = 0.5 if has_phishing_cat else 1.0

        # ----- Pattern signals (additive, bounded) -----
        # URL shape alone never lifts a URL above LOW; anything higher needs
        # provider evidence (floors below). None of it applies to a benign
        # host.
        if not is_benign:
            if url_sig.get("is_ip_based_url"):
                extra += 12
                active.append("URL.ip_based_url=True")
            if url_sig.get("url_has_nonstandard_port"):
                extra += 10
                active.append("URL.non_standard_port=True")
            if url_sig.get("suspicious_extension"):
                extra += 18
                active.append(
                    f"URL.suspicious_extension={url_sig['suspicious_extension']}"
                )
            if url_sig.get("suspicious_path"):
                extra += 12
                active.append("URL.suspicious_path=True")
            if url_sig.get("is_plain_http"):
                extra += 8
                active.append("URL.plain_http_ip=True")
            # A download-shaped path without an observed binary payload is
            # shape only (its token already counts as suspicious_path).
            if download_shape and not binary_ct:
                extra += int(round(8 * download_damping))

            # Cap the pattern-only contribution at the top of LOW. The
            # escalation past LOW must come from provider evidence (floors
            # below).
            if extra > _URL_PATTERN_CAP:
                extra = _URL_PATTERN_CAP
            if extra:
                items.append(ScoreAdjustment(
                    "url_pattern_signals", "URL pattern sinyalleri", extra
                ))

        def _item(key: str, label: str, points: int) -> int:
            if points:
                items.append(ScoreAdjustment(key, label, points))
            return points

        # ----- Category-driven additive lift (provider-grounded) -----
        if has_known_infection:
            extra += _item(
                "known_infection_source_category",
                "Provider kategorisi: known infection source", 20,
            )
            active.append("URL.category=known_infection_source")
            applied_signals.append("known_infection_source_category")
            reasons.append(
                "Provider kategorisi bu URL'yi known infection source olarak işaretledi."
            )
        elif has_phishing_cat:
            extra += _item(
                "phishing_fraud_category", "Provider kategorisi: phishing / fraud", 14
            )
            active.append("URL.category=phishing_fraud")
            applied_signals.append("phishing_fraud_category")
            reasons.append(
                "Provider kategorisi bu URL'yi phishing/fraud olarak etiketledi "
                f"({', '.join(suspicious_categories[:3])})."
            )
        elif has_malware_cat:
            extra += _item(
                "malware_family_category", "Provider kategorisi: malware family", 18
            )
            active.append("URL.category=malware_family")
            applied_signals.append("malware_family_category")
            reasons.append(
                "Provider kategorisi bu URL'yi malicious olarak etiketledi "
                f"({', '.join(suspicious_categories[:3])})."
            )

        # Soft-category bumps (suspicious / newly registered / parked /
        # dynamic dns / anonymizer). They never push above MEDIUM on their
        # own; their value is in corroborating VT/OTX evidence.
        if not is_benign and has_soft_signal:
            extra += _item(
                "suspicious_or_newly_registered_category",
                "Provider kategorisi: suspicious / newly registered", 6,
            )
            active.append(f"URL.soft_category={','.join(soft_cats[:3])}")
            applied_signals.append("suspicious_or_newly_registered_category")
            if is_newly_registered:
                reasons.append(
                    "Provider host'u yeni kayıtlı bir site olarak etiketledi "
                    "— phishing/typosquatting riskinin yüksek olduğu dönem."
                )

        # ----- Suspicious-count contribution (separate from malicious) -----
        if vt_sus >= 3 and vt_tot >= 20:
            extra += _item(
                "vt_suspicious_engines", "VirusTotal suspicious engine sayısı", 6
            )
            active.append(f"URL.vt_suspicious={vt_sus}/{vt_tot}")
            applied_signals.append("vt_suspicious_engines")

        # ----- Download-shaped path + binary content-type -----
        if not is_benign and (download_shape or binary_ct):
            if download_shape and binary_ct:
                extra += _item(
                    "download_binary_content_type",
                    "Download path + binary content-type",
                    int(round(14 * download_damping)),
                )
                applied_signals.append("download_binary_content_type")
                reasons.append(
                    "URL, indirme biçimli bir path üzerinden binary payload sunuyor "
                    f"(content-type={content_type})."
                )
            elif download_shape:
                # Shape only: its points count under the pattern cap above.
                applied_signals.append("download_path")
                reasons.append(
                    "URL path'i indirme biçiminde (download.php / /download / "
                    "get.php) — yaygın bir phishing dağıtım pattern'i."
                )
            elif binary_ct:
                extra += _item(
                    "binary_content_type", "Binary content-type",
                    int(round(6 * download_damping)),
                )
                applied_signals.append("binary_content_type")
                reasons.append(
                    f"URL last_http_response_content_type={content_type} — "
                    "binary payload dağıtımı."
                )
            active.append(f"URL.content_type={content_type or 'n/a'}")
            if isinstance(http_status, int):
                active.append(f"URL.http_status={http_status}")

        # ----- OTX corroboration (mild bumps; never HIGH on its own) -----
        # The OTX envelope (_score_otx) already scores the pulse count. This
        # URL bump is a *corroboration* bonus, so it only applies when an
        # independent signal exists — otherwise the same pulses would be
        # counted twice (e.g. https://example.com/: VT 0/93, 17 pulses was
        # 15 + 20 = 35 MEDIUM). Pulses are intel mentions, not verdicts.
        has_independent_signal = (
            vt_mal > 0
            or bool(suspicious_categories)
            or (not is_benign and has_soft_signal)
            or (not is_benign and any(
                url_sig.get(k) for k in (
                    "is_ip_based_url", "url_has_nonstandard_port",
                    "suspicious_extension", "suspicious_path",
                )
            ))
        )
        if has_independent_signal:
            if otx_pulses >= 10:
                extra += _item("otx_pulses_high", "OTX pulse corroboration (yüksek)", 20)
                active.append(f"URL.otx_pulses={otx_pulses}")
                applied_signals.append("otx_pulses_high")
            elif otx_pulses >= 3:
                extra += _item("otx_pulses_corroboration", "OTX pulse corroboration", 12)
                active.append(f"URL.otx_pulses={otx_pulses}")
                applied_signals.append("otx_pulses_corroboration")
            elif otx_pulses >= 1:
                extra += _item("otx_pulses_corroboration", "OTX pulse corroboration", 6)
                active.append(f"URL.otx_pulses={otx_pulses}")
                applied_signals.append("otx_pulses_corroboration")

        # ----- VT detection floors (deterministic, mirror hash floors) -----
        # Provider evidence: applies on every host, allow-listed ones too.
        if vt_mal >= 20:
            floor = max(floor, 70)
            applied_signals.append("vt_detection_floor_70")
        elif vt_mal >= 10 or (vt_tot >= 40 and (vt_mal / vt_tot) >= 0.20):
            floor = max(floor, 60)
            applied_signals.append("vt_detection_floor_60")
        elif vt_tot > 0 and (vt_mal / vt_tot) >= 0.10 and vt_mal >= 8:
            floor = max(floor, 45)
            applied_signals.append("vt_detection_floor_45")

        # ----- Cross-signal floors (pattern + provider) -----
        ip_url = bool(url_sig.get("is_ip_based_url"))
        non_std = bool(url_sig.get("url_has_nonstandard_port"))
        has_sh = (url_sig.get("suspicious_extension") or "") == ".sh"
        any_payload = bool(url_sig.get("suspicious_extension")) or bool(
            url_sig.get("suspicious_path")
        )
        # Floors that rest on URL shape never apply to a benign host; the
        # category + VT ones are provider evidence and apply everywhere.
        pattern_floors = not is_benign

        # Pure pattern triad: lift into low-MEDIUM only.
        if pattern_floors and ip_url and non_std and url_sig.get("suspicious_extension"):
            floor = max(floor, 45)
            reasons.append(
                "URL pattern: IP tabanlı host + standart dışı port + "
                "şüpheli script uzantısı."
            )

        # IP host + .sh + VT corroboration.
        if pattern_floors and ip_url and has_sh and vt_mal >= 5:
            floor = max(floor, 55)
            reasons.append(
                f"IP tabanlı shell script URL'si "
                f"{vt_mal}/{vt_tot or 'n'} VT engine tarafından doğrulandı."
            )

        # known_infection_source + VT corroboration.
        if has_known_infection and vt_mal >= 5:
            floor = max(floor, 60)
            applied_signals.append("known_infection_plus_vt_floor")
            reasons.append(
                f"known infection source kategorisi "
                f"{vt_mal}/{vt_tot or 'n'} VT engine tarafından doğrulandı."
            )

        # Phishing/fraud category + VT corroboration is the
        # zoom.web-interviews.live style case — keep within MEDIUM but
        # never let it fall back to LOW even if the additive lift was bounded.
        if has_phishing_cat and vt_mal >= 5:
            floor = max(floor, 45)
            applied_signals.append("phishing_fraud_plus_vt_floor")
            reasons.append(
                f"phishing/fraud kategorisi "
                f"{vt_mal}/{vt_tot or 'n'} VT engine tarafından doğrulandı."
            )
            # If we also have OTX corroboration push a hair higher so
            # the verdict comfortably sits in MEDIUM rather than the
            # bottom edge of it.
            if otx_pulses >= 1:
                floor = max(floor, 50)
                applied_signals.append("phishing_otx_corroboration_floor")

        # The HIGH-grade combination.
        if pattern_floors and ip_url and has_sh and has_known_infection and vt_mal >= 10:
            floor = max(floor, 70)
            reasons.append(
                "IP tabanlı shell script URL'si + known infection source "
                f"kategorisi + {vt_mal} VT detection → HIGH."
            )

        # URLhaus-like payload pattern (IP host + non-standard port +
        # payload path / extension). The shape alone is not evidence: the
        # HIGH floor needs VirusTotal detections or a malicious category.
        urlhaus_shape = pattern_floors and ip_url and non_std and any_payload
        corroborated = vt_mal >= 5 or bool(suspicious_categories)
        if urlhaus_shape and corroborated:
            floor = max(floor, 65)
            applied_signals.append("urlhaus_payload_pattern_floor")
            reasons.append(
                "URLhaus benzeri payload pattern'i provider kanıtıyla "
                "doğrulandı: standart dışı porttaki IP host, "
                "executable / shell payload sunuyor."
            )
            if vt_mal >= 10:
                floor = max(floor, 75)
                applied_signals.append("urlhaus_plus_vt_floor")
                reasons.append(
                    f"URLhaus pattern + {vt_mal} VT detection → güçlü HIGH."
                )

        if is_benign:
            applied_signals.insert(0, "benign_host_allowlist")
            reasons.append(
                "Benign host allowlist: URL pattern kuralları uygulanmaz; "
                "provider kanıtı yine de sayılır."
            )

        return extra, floor, reasons, active, applied_signals, items

    # ------------------------------------------------------------------
    # Qualitative summaries
    # ------------------------------------------------------------------

    def _evidence_strength(
        self,
        *,
        vt_ratio: Optional[float],
        vt_total: Optional[int],
        vt_malicious: Optional[int],
        otx_pulses: int,
        abuse_conf: int,
        crowdsec_malicious: bool,
    ) -> str:
        """Map raw provider signal facts onto a qualitative bucket.

        OTX pulse counts are intelligence *mentions* (a pulse may list an
        indicator as context, sinkhole, or false positive). They raise the
        bucket only when another provider independently reports malicious
        activity; on their own they stay "weak".
        """
        otx_corroborated = (
            (vt_malicious or 0) > 0 or abuse_conf > 0 or crowdsec_malicious
        )
        if not otx_corroborated and otx_pulses > 0:
            otx_pulses = 1  # still counts as a (weak) mention below
        very_strong = (
            (vt_ratio is not None and vt_ratio >= 0.80 and (vt_total or 0) >= 20)
            and (otx_pulses >= 10 or crowdsec_malicious or abuse_conf >= 75)
        )
        if very_strong:
            return "very_strong"

        strong = (
            (vt_ratio is not None and vt_ratio >= 0.50 and (vt_malicious or 0) >= 10)
            or (abuse_conf >= 90 and otx_pulses >= 5)
            or (otx_pulses >= 25)
        )
        if strong:
            return "strong"

        moderate = (
            (vt_ratio is not None and vt_ratio >= 0.20 and (vt_malicious or 0) >= 5)
            or (abuse_conf >= 50)
            or (otx_pulses >= 5)
            or crowdsec_malicious
        )
        if moderate:
            return "moderate"

        if (vt_malicious or 0) > 0 or otx_pulses > 0 or abuse_conf > 0:
            return "weak"
        return "none"

    def _detection_confidence(
        self,
        *,
        vt_ratio: Optional[float],
        vt_total: Optional[int],
        vt_malicious: Optional[int] = None,
        otx_pulses: int,
        abuse_conf: int,
        crowdsec_malicious: bool,
        provider_results: Dict[str, ProviderResult],
        is_url: bool = False,
        url_sig: Optional[Dict[str, Any]] = None,
        suspicious_categories: Optional[List[str]] = None,
    ) -> float:
        """
        Quality-weighted detection confidence (0..0.95).

        Replaces the previous "fraction of providers that responded" metric.
        Strong, corroborated signals lift confidence; sparse evidence keeps
        it low even if every provider returned successfully.

        URL-mode adds pattern + category contributions on top of the
        provider-driven base, mirroring the URL scoring floors.
        """
        score = 0.0

        if vt_ratio is not None:
            if vt_ratio >= 0.80 and (vt_total or 0) >= 20:
                score += 0.55
            elif vt_ratio >= 0.50:
                score += 0.40
            elif vt_ratio >= 0.20:
                score += 0.20
            elif vt_ratio > 0:
                score += 0.05

        if otx_pulses >= 25:
            score += 0.30
        elif otx_pulses >= 10:
            score += 0.20
        elif otx_pulses >= 1:
            score += 0.08

        if abuse_conf >= 75:
            score += 0.30
        elif abuse_conf >= 50:
            score += 0.18
        elif abuse_conf >= 25:
            score += 0.08

        if crowdsec_malicious:
            score += 0.20

        # URL-specific calibration. Provider-grounded URL evidence lifts
        # detection confidence on any host; pattern-derived bumps never apply
        # to a benign host.
        if is_url and url_sig:
            vt_mal = vt_malicious or 0
            vt_tot = vt_total or 0
            if vt_mal >= 10 and vt_tot >= 40:
                score += 0.35
            cats = suspicious_categories or []
            if "known infection source" in cats:
                score += 0.25
            if not url_sig.get("is_benign_host"):
                pattern_strong = (
                    url_sig.get("is_ip_based_url")
                    and (
                        url_sig.get("suspicious_extension")
                        or url_sig.get("suspicious_path")
                    )
                )
                if pattern_strong:
                    score += 0.20
                if otx_pulses >= 10:
                    # Already counted above (0.20); add small URL-specific
                    # corroboration bump on top so 10+ pulses near a payload
                    # URL land above the moderate band.
                    score += 0.05

        # Tiny floor when at least one provider answered with a verdict so
        # the UI does not show 0% when there is partial evidence.
        responded = sum(
            1 for name, r in provider_results.items()
            if r and r.is_success() and _has_verdict(name, r)
        )
        if responded > 0 and score == 0.0:
            score = 0.05

        return round(min(0.95, score), 2)
