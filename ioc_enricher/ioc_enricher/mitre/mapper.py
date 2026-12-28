"""
MITRE ATT&CK mapping module.

Maps threat signals from provider data to the most relevant MITRE
ATT&CK tactics and techniques.  The mapping is heuristic and rule-based
(no external API required).

Evidence proportionality
────────────────────────
A technique is only emitted when a provider signal *specifically* supports
it, and every entry carries a ``basis``:

* ``observed``   — the provider directly observed the behaviour
                   (CrowdSec engines seeing the IP scan them).
* ``reported``   — threat-intel reports / categories attribute the
                   behaviour (VT "command and control" category, AbuseIPDB
                   brute-force reports, OTX pulse titled "… C2 …").
* ``contextual`` — infrastructure or exposure that *may* enable the
                   technique (Tor exit node, exposed CVEs, leaked creds).

Generic reputation (VT malicious count on an IP, AbuseIPDB confidence,
OTX pulse counts) is NOT evidence of C2 (T1071) or dynamic resolution
(T1568) and no longer produces those techniques.

Reference: https://attack.mitre.org/
"""
from __future__ import annotations

import re
from dataclasses import replace
from typing import Any, Dict, Iterable, List

from ..core.scoring import crowdsec_vouches
from ..models.ioc import IOCType
from ..models.result import MITREEntry, ProviderResult
from ..utils.logger import get_logger

log = get_logger(__name__)


# ---------------------------------------------------------------------------
# Static tactic / technique definitions
# ---------------------------------------------------------------------------

_T = MITREEntry  # alias for readability in the tables below

_SCANNING_ENTRY = _T(
    tactic="Reconnaissance",
    technique_id="T1595",
    technique_name="Active Scanning",
    description="The IP has been observed or reported conducting internet scanning activity.",
)
_EXPL_PUBLIC_APPS = _T(
    tactic="Initial Access",
    technique_id="T1190",
    technique_name="Exploit Public-Facing Application",
    description="Exposed services with known CVEs increase the risk of exploitation.",
)
_C2_ENTRY = _T(
    tactic="Command and Control",
    technique_id="T1071",
    technique_name="Application Layer Protocol",
    description="Threat intelligence specifically associates this IOC with C2 infrastructure.",
)
_MALWARE_DELIVERY = _T(
    tactic="Execution",
    technique_id="T1204",
    technique_name="User Execution",
    description="File hash detected as malware, likely delivered via user interaction.",
)
_PHISHING_ENTRY = _T(
    tactic="Initial Access",
    technique_id="T1566",
    technique_name="Phishing",
    description="Email or URL associated with phishing campaigns.",
)
_PROXY_ENTRY = _T(
    tactic="Command and Control",
    technique_id="T1090",
    technique_name="Proxy",
    description=(
        "IP is a Tor exit node / anonymisation proxy. Adversaries may route "
        "traffic through it; this is infrastructure context, not proof of "
        "malicious use."
    ),
)
_DYNAMIC_RESOLUTION = _T(
    tactic="Command and Control",
    technique_id="T1568",
    technique_name="Dynamic Resolution",
    description="Domain categorised as dynamic DNS infrastructure.",
)
_BRUTE_FORCE = _T(
    tactic="Credential Access",
    technique_id="T1110",
    technique_name="Brute Force",
    description="IP reported for brute-force / credential-guessing attempts.",
)

# Category / pulse-title terms that specifically indicate C2 infrastructure.
_C2_TERMS = re.compile(
    r"\b(c2|c&c|cnc|command[\s_-]*and[\s_-]*control|botnet|cobalt[\s_-]*strike|beacon)\b",
    re.IGNORECASE,
)

# AbuseIPDB report categories → (entry, label).
# https://www.abuseipdb.com/categories
_ABUSE_CATEGORY_MAP: Dict[int, tuple] = {
    14: (_SCANNING_ENTRY, "Port Scan"),
    18: (_BRUTE_FORCE, "Brute-Force"),
    22: (_BRUTE_FORCE, "SSH"),
    21: (_EXPL_PUBLIC_APPS, "Web App Attack"),
}


class MITREMapper:
    """
    Map enrichment results to MITRE ATT&CK tactics and techniques.

    Usage::

        mapper = MITREMapper()
        entries = mapper.map(ioc_type, provider_results)
    """

    def map(
        self,
        ioc_type: IOCType,
        provider_results: Dict[str, ProviderResult],
    ) -> List[MITREEntry]:
        """
        Return a deduplicated list of relevant MITRE ATT&CK entries.

        Args:
            ioc_type:         Validated IOC type.
            provider_results: Provider results keyed by provider name.

        Returns:
            List of :class:`MITREEntry` objects (may be empty). Each entry
            carries ``basis`` and ``evidence`` (first supporting signal wins).
        """
        seen_ids: set[str] = set()
        entries: List[MITREEntry] = []

        def _add(entry: MITREEntry, basis: str, evidence: str) -> None:
            if entry.technique_id not in seen_ids:
                seen_ids.add(entry.technique_id)
                entries.append(replace(entry, basis=basis, evidence=evidence))

        # --- VirusTotal signals ---
        vt = self._data(provider_results, "VirusTotal")
        if vt:
            mal = self._int(vt.get("malicious_count"))
            total = self._int(vt.get("total_engines"))
            labels = self._category_labels(vt.get("categories"))
            if mal > 0:
                if ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256):
                    _add(_MALWARE_DELIVERY, "reported",
                         f"VirusTotal: {mal}/{total} engine malicious (file).")
                elif ioc_type == IOCType.URL:
                    _add(_PHISHING_ENTRY, "reported",
                         f"VirusTotal: {mal}/{total} engine malicious (URL).")
            c2_labels = [l for l in labels if _C2_TERMS.search(l)]
            if c2_labels:
                _add(_C2_ENTRY, "reported",
                     f"VirusTotal category: {', '.join(c2_labels[:2])}.")
            if ioc_type == IOCType.DOMAIN and any(
                "dynamic dns" in l.lower() for l in labels
            ):
                _add(_DYNAMIC_RESOLUTION, "contextual",
                     "VirusTotal category: dynamic DNS.")

        # --- AbuseIPDB signals ---
        abuse = self._data(provider_results, "AbuseIPDB")
        if abuse:
            if abuse.get("is_tor"):
                _add(_PROXY_ENTRY, "contextual", "AbuseIPDB: Tor exit node.")
            for cat in self._abuse_categories(abuse):
                mapped = _ABUSE_CATEGORY_MAP.get(cat)
                if mapped:
                    entry, label = mapped
                    _add(entry, "reported",
                         f"AbuseIPDB report category: {label} ({cat}).")

        # --- Shodan signals ---
        shodan = self._data(provider_results, "Shodan")
        if shodan and shodan.get("vulns"):
            vulns = list(shodan.get("vulns") or [])
            _add(_EXPL_PUBLIC_APPS, "contextual",
                 f"Shodan: {len(vulns)} exposed CVE(s) ({', '.join(map(str, vulns[:3]))}).")

        # --- CrowdSec signals (not for an IP CrowdSec itself vouches for) ---
        crowdsec = self._data(provider_results, "CrowdSec")
        if crowdsec and not crowdsec_vouches(crowdsec):
            scans = [
                b["name"] for b in crowdsec.get("behaviors") or []
                if isinstance(b, dict) and str(b.get("name")).endswith(":scan")
            ]
            if scans:
                _add(_SCANNING_ENTRY, "observed",
                     f"CrowdSec: scanning observed ({', '.join(scans[:3])}; "
                     f"reputation={crowdsec.get('reputation', 'unknown')}).")

        # --- OTX signals (only C2-specific pulse titles/tags count) ---
        otx = self._data(provider_results, "AlienVault OTX")
        if otx and self._int(otx.get("pulse_count")) > 0:
            texts = [
                str(p.get("name") or "")
                for p in (otx.get("pulse_references") or [])
                if isinstance(p, dict)
            ] + [str(t) for t in (otx.get("tags") or [])]
            c2_hits = [t for t in texts if _C2_TERMS.search(t)]
            if c2_hits:
                _add(_C2_ENTRY, "reported",
                     f"OTX pulse: \"{c2_hits[0][:80]}\".")

        # --- ZeroBounce signals ---
        # A toxic address (abuse/spam, bot-created) fits phishing delivery but
        # is not a phishing report, so the basis stays contextual. Other
        # verdicts are deliverability facts, not attack evidence.
        zb = self._data(provider_results, "ZeroBounce")
        if zb and zb.get("sub_status") == "toxic":
            _add(_PHISHING_ENTRY, "contextual",
                 "ZeroBounce: toxic address (known for abuse/spam or bot-created).")

        log.debug("MITRE mapping: %d entries for %s", len(entries), ioc_type.value)
        return entries

    # ------------------------------------------------------------------

    @staticmethod
    def _data(
        provider_results: Dict[str, ProviderResult], name: str
    ) -> dict | None:
        result = provider_results.get(name)
        if result and result.is_success() and result.data:
            return result.data
        return None

    @staticmethod
    def _int(value: Any) -> int:
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _category_labels(raw: Any) -> List[str]:
        if isinstance(raw, dict):
            return [str(v) for v in raw.values() if v is not None]
        if isinstance(raw, list):
            return [str(v) for v in raw if isinstance(v, str)]
        return []

    @classmethod
    def _abuse_categories(cls, data: dict) -> List[int]:
        found: List[int] = []

        def _collect(values: Iterable[Any]) -> None:
            for v in values or []:
                n = cls._int(v)
                if n and n not in found:
                    found.append(n)

        _collect(data.get("categories") or [])
        for report in data.get("recent_reports") or []:
            if isinstance(report, dict):
                _collect(report.get("categories") or [])
        return found
