"""
Role-based report detail — enforced on the server, not only in the UI.

Three views of one :class:`EnrichmentDTO`:

* ``everyday`` — ``user`` accounts (and anonymous dev-mode callers): the
  plain report. Technical fields are removed before the response is built,
  so they cannot be read from the API either.
* ``analyst`` — SOC (``analyst``) accounts and API-key integrations: the full
  technical report, unchanged.
* ``admin`` — ``admin`` accounts: the technical report plus an operational
  block under ``meta["admin"]`` (timings, provider outcomes, cache state and
  which providers ran on the account's own keys — never key material).

Unknown roles get the least detailed view. ``meta["audience"]`` tells the
client which view it received. ``meta`` is a free-form mapping in the
schema, so the response model itself is unchanged.
"""
from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Iterable, List, Optional

from .schemas import EnrichmentDTO

EVERYDAY = "everyday"
ANALYST = "analyst"
ADMIN = "admin"
AUDIENCES = (EVERYDAY, ANALYST, ADMIN)

#: How much detail each view carries, for "may this view read that report".
AUDIENCE_RANK = {EVERYDAY: 0, ANALYST: 1, ADMIN: 2}

#: Provider summary keys the plain report explains in everyday language
#: (frontend ``everydayProviderFacts``). Everything else is technical —
#: including OTX ``malware_families``, which only the SOC views carry.
EVERYDAY_SUMMARY_KEYS = frozenset({
    "abuse_confidence_score", "total_reports", "last_reported_at", "is_whitelisted",
    "last_seen",
    # Reports saved while GreyNoise was a provider.
    "classification", "noise", "riot",
    "pulse_count", "last_analysis_date", "ports",
})

#: The same, for names another provider uses with a different meaning.
_EVERYDAY_PROVIDER_KEYS = {
    "CrowdSec": frozenset({"reputation", "background_noise", "false_positives"}),
}

#: Risk fields the plain report uses; the rest (calibration, floors,
#: adjustments, raw signals) is analyst detail.
_EVERYDAY_RISK_FIELDS = frozenset({
    "score", "level", "breakdown", "detection_confidence", "evidence_status",
    "evidence_strength", "is_known_test_file", "provider_coverage", "unavailable_providers",
    "verdict", "requires_human_review", "review_cause", "no_known_threat",
})

_EVERYDAY_META_KEYS = frozenset({"from_cache", "timestamp", "request_id"})


def audience_for(principal: Any) -> str:
    """The report view for an authenticated principal (see module docstring)."""
    auth_type = getattr(principal, "auth_type", None)
    if auth_type == "api_key":
        return ANALYST  # server-to-server integrations keep the full report
    if auth_type == "user":
        role = getattr(principal, "scope", None)
        if role == "admin":
            return ADMIN
        if role == "analyst":
            return ANALYST
    return EVERYDAY


def shape_for_audience(
    dto: EnrichmentDTO,
    audience: str,
    *,
    own_key_providers: Optional[Iterable[str]] = None,
) -> EnrichmentDTO:
    """A copy of *dto* carrying exactly what *audience* may see."""
    if audience not in AUDIENCES:
        audience = EVERYDAY
    shaped = dto.model_copy(deep=True)
    if audience == EVERYDAY:
        _make_everyday(shaped)
    elif audience == ADMIN:
        shaped.meta["admin"] = _admin_block(shaped, own_key_providers)
    shaped.meta["audience"] = audience
    return shaped


def _make_everyday(dto: EnrichmentDTO) -> None:
    risk = dto.risk
    for name in type(risk).model_fields:
        if name not in _EVERYDAY_RISK_FIELDS:
            setattr(risk, name, [] if name == "reasons" else None)
    for provider in dto.providers:
        allowed = EVERYDAY_SUMMARY_KEYS | _EVERYDAY_PROVIDER_KEYS.get(provider.name, frozenset())
        provider.data_summary = {
            k: v for k, v in provider.data_summary.items() if k in allowed
        }
        provider.response_time_ms = None
        provider.error = None
    for technique in dto.mitre:
        technique.description = None
        technique.evidence = None
    if dto.ai_analysis is not None:
        dto.ai_analysis.analyst_note = ""
        dto.ai_analysis.audit_trail = None
        dto.ai_analysis.weak_signals = []
    dto.meta = {k: v for k, v in dto.meta.items() if k in _EVERYDAY_META_KEYS}


def _admin_block(dto: EnrichmentDTO, own_key_providers: Optional[Iterable[str]]) -> Dict[str, Any]:
    timings = {
        p.name: p.response_time_ms for p in dto.providers if p.response_time_ms is not None
    }
    block: Dict[str, Any] = {
        "provider_timings_ms": timings,
        "provider_status_counts": dict(Counter(p.status for p in dto.providers)),
        "execution_time_ms": dto.meta.get("execution_time_ms"),
        "from_cache": dto.meta.get("from_cache"),
        "cached_at": dto.meta.get("timestamp"),
        "request_id": dto.meta.get("request_id"),
    }
    if own_key_providers is not None:
        # Provider ids only — a key, or any part of one, never leaves the vault.
        block["providers_with_own_key"] = sorted(set(own_key_providers))
    return block


# ---------------------------------------------------------------------------
# Saved reports
# ---------------------------------------------------------------------------

#: Reports saved before views existed were full technical reports.
_LEGACY_REPORT_AUDIENCE = ANALYST


def report_for_audience(report: Dict[str, Any], audience: str) -> Optional[Dict[str, Any]]:
    """
    A servable report (``EnrichmentService.get_report``) as *audience* may see
    it, or None when it must not be served to that reader.

    JSON content is re-shaped for the reader. Markdown cannot be filtered, so
    a markdown report saved for a more detailed view than the reader's is not
    served at all.
    """
    if audience not in AUDIENCES:
        audience = EVERYDAY
    fmt = report.get("format")
    if fmt == "json":
        try:
            dto = EnrichmentDTO.model_validate(report.get("content"))
        except ValueError:
            return None
        return {**report, "content": shape_for_audience(dto, audience).model_dump(mode="json")}
    metadata = report.get("metadata")
    saved_for = metadata.get("audience") if isinstance(metadata, dict) else None
    if saved_for not in AUDIENCES:
        saved_for = _LEGACY_REPORT_AUDIENCE
    if AUDIENCE_RANK[saved_for] > AUDIENCE_RANK[audience]:
        return None
    return report


# ---------------------------------------------------------------------------
# Plain markdown (saved reports of everyday accounts)
# ---------------------------------------------------------------------------

_LEVEL_TR = {"CRITICAL": "Kritik", "HIGH": "Yüksek", "MEDIUM": "Orta", "LOW": "Düşük"}
_REVIEW_CAUSE_TR = {
    "scanner": " (bilinen bir internet tarayıcısı)",
    "conflict": " (kaynaklar çelişiyor)",
}
_STATUS_TR = {
    "success": "yanıt verdi", "not_found": "kayıt bulunamadı", "error": "hata",
    "timeout": "zaman aşımı", "rate_limited": "kota sınırı", "skipped": "atlandı",
}


_MISSING_TR = {"pending": "bekleniyor", "failed": "tamamlanamadı"}
_REASON_TR = {"monthly_quota": " (aylık kota dolmuş olabilir)"}


def _md(text: Any) -> str:
    """
    One line of untrusted text, safe to place in markdown: newlines are
    collapsed (no injected headings or list items) and the characters that
    form links, images, HTML, code or emphasis are escaped. Dots and dashes
    stay, so indicators remain readable.
    """
    value = " ".join(str(text).split())
    for ch in "\\`*_[]()<>|":
        value = value.replace(ch, "\\" + ch)
    return value


def everyday_markdown(dto: EnrichmentDTO) -> str:
    """A plain-language markdown report built only from an everyday-shaped DTO."""
    risk = dto.risk
    if risk.evidence_status == "insufficient_data":
        level = "Bilinmiyor"
    else:
        level = _LEVEL_TR.get(str(risk.level).upper(), _md(risk.level))
    cause = _REVIEW_CAUSE_TR.get(risk.review_cause or "", "")
    missing = [
        f"- **Not:** {_md(p.name)} {_MISSING_TR[p.state]}{_REASON_TR.get(p.reason, '')}; bu sonuç kesin değildir."
        for p in (dto.completion.providers if dto.completion else [])
    ]
    lines: List[str] = [
        "# IOC Analiz Raporu",
        "",
        f"- **Gösterge:** {_md(dto.ioc)}",
        f"- **Tür:** {_md(dto.ioc_type)}",
        f"- **Risk:** {level} ({_md(risk.score)}/100)",
        *([f"- **Not:** İnsan incelemesi gerekli{cause}"] if risk.requires_human_review else []),
        *missing,
        "",
        "## Kaynaklar",
        "",
    ]
    for provider in dto.providers:
        status = _STATUS_TR.get(provider.status, _md(provider.status))
        lines.append(f"- {_md(provider.name)}: {status}")
    if dto.mitre:
        lines += ["", "## MITRE ATT&CK", ""]
        for t in dto.mitre:
            lines.append(f"- {_md(t.technique_id or '')} {_md(t.technique_name or '')}".rstrip())
    ai = dto.ai_analysis
    if ai is not None and ai.summary:
        lines += ["", "## Özet", "", _md(ai.summary)]
    lines += [
        "",
        "_Bu sade rapordur; teknik ayrıntılar SOC Ekip Üyesi rolündeki hesaplara gösterilir._",
        "",
    ]
    return "\n".join(lines)
