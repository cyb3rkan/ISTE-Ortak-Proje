"""
Provider and AI text must stay plain text in a Markdown report: a saved
``.md`` opened in a viewer must not show injected links, remote images,
headings, list items or table cells.
"""
from __future__ import annotations

import re

import pytest

from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import (
    AIAnalysis, EnrichmentResult, MITREEntry, ProviderResult, ProviderStatus,
    Recommendation, WeakSignal,
)
from ioc_enricher.reports.generator import ReportGenerator

PAYLOAD = (
    "x ![p](https://evil.test/p.png) [tikla](https://evil.test) www.evil.test "
    "<img src=x> `kod` a|b *k* _i_ ~~s~~\r\n\r\n# Sahte\n- madde\n| h1 | h2 |\u2028# Sahte2"
)


def _report(ioc="1.2.3.4") -> str:
    providers = {
        "VirusTotal": ProviderResult(
            "VirusTotal", ProviderStatus.SUCCESS,
            {"malicious_count": 1, "total_engines": 90, "note": PAYLOAD + "\n```\n# Sahte"}),
        "Shodan": ProviderResult("Shodan", ProviderStatus.ERROR, error=PAYLOAD),
    }
    risk = RiskScorer().score(providers)
    risk.reasons.append(PAYLOAD)
    risk.active_data_points.append(PAYLOAD)
    risk.unavailable_providers.append(PAYLOAD)
    ai = AIAnalysis(
        summary=PAYLOAD, analyst_note=PAYLOAD, key_findings=[PAYLOAD], tags=[PAYLOAD],
        recommendations=[PAYLOAD], prioritized_recommendations=[Recommendation(PAYLOAD, "high", PAYLOAD)],
        why_malicious=[PAYLOAD], why_benign=[PAYLOAD],
        weak_signals=[WeakSignal(message=PAYLOAD, signal_type=PAYLOAD)], ai_provider=PAYLOAD,
    )
    return ReportGenerator().to_markdown(EnrichmentResult(
        ioc=ioc, ioc_type=IOCType.IPV4, provider_results=providers, risk_score=risk,
        mitre_mappings=[MITREEntry(PAYLOAD, PAYLOAD, PAYLOAD, PAYLOAD, "reported", PAYLOAD)],
        ai_analysis=ai,
    ))


def _outside_code(md: str) -> str:
    """The report without fenced blocks and code spans, where nothing is parsed."""
    md = re.sub(r"^```json\n.*?^```$", "", md, flags=re.S | re.M)
    return re.sub(r"`[^`\n]*`", "", md)


def test_untrusted_text_cannot_add_links_images_or_html():
    text = _outside_code(_report())
    assert "evil.test" in text  # the text itself is still reported
    assert not re.search(r"(?<!\\)\]\(", text)
    assert not re.search(r"(?<!\\)\[", text)
    assert not re.search(r"(?i)(https?|ftp)://|www\.", text)
    assert "<img" not in text


def test_untrusted_text_cannot_add_lines():
    text = _outside_code(_report())
    assert not re.search(r"^\s*(#+ Sahte|- madde|\| h1)", text, flags=re.M)
    assert not re.search(r"^[>\-] *# ", text, flags=re.M)


def test_untrusted_text_cannot_add_table_cells():
    rows = [line for line in _report().split("\n") if line.startswith("|")]
    for row in rows:
        cells = len(re.findall(r"(?<!\\)\|", row)) - 1
        assert cells in (2, 3), row
    assert any("evil.test" in row and "HIGH" in row for row in rows)


def test_provider_text_cannot_close_the_json_fence():
    assert _report().count("```") == 2


@pytest.mark.parametrize("ioc", ["http://evil.test/a_b?x=1&y=2", "snake_case.example.com"])
def test_the_ioc_is_shown_unchanged(ioc):
    assert f"| **IOC** | `{ioc}` |" in _report(ioc)


def test_a_pipe_in_the_ioc_stays_in_its_cell():
    assert r"| **IOC** | `http://a.test/x\|y` |" in _report("http://a.test/x|y")


def test_unicode_case_folding_cannot_break_the_report():
    # "ſ" (U+017F) matches "s" when a pattern ignores case beyond ASCII.
    from ioc_enricher.reports.generator import _safe
    for text in ("http\u017f://evil.test", "HTTPS://evil.test", "WwW.evil.test"):
        assert "evil.test" in _safe(text)
    assert _safe("HTTPS://evil.test") == "hxxps://evil.test"
