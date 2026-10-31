"""
The system prompt must tell the model the same length and count limits the
reply validator enforces.

The validator rejects a whole reply when one field is over its limit (see
test_ai_output_validation: ``finding-too-long``). A model that is never told
the limits writes long bullet points, every reply is rejected, and the user
only ever sees the deterministic fallback — the AI analysis silently
disappears. The limits are therefore stated in the prompt, and this test
keeps the two in step.
"""
from __future__ import annotations

import json

import pytest

from ioc_enricher.core import analyzer


@pytest.mark.parametrize(
    "field,max_len",
    [
        ("summary", analyzer.REPLY_SUMMARY_MAX_LEN),
        ("analyst_note", analyzer.REPLY_NOTE_MAX_LEN),
        ("key_findings", analyzer.REPLY_ITEM_MAX_LEN),
        ("why_malicious", analyzer.REPLY_ITEM_MAX_LEN),
        ("why_benign", analyzer.REPLY_ITEM_MAX_LEN),
        ("action", analyzer.REPLY_ITEM_MAX_LEN),
        ("rationale", analyzer.REPLY_ITEM_MAX_LEN),
        ("message", analyzer.REPLY_ITEM_MAX_LEN),
        ("tags", analyzer.REPLY_TAG_MAX_LEN),
    ],
)
def test_prompt_states_each_length_limit(field, max_len):
    limits = analyzer.reply_limits_text()
    assert limits in analyzer._SYSTEM_PROMPT
    line = next((ln for ln in limits.splitlines() if f"{field}" in ln), None)
    assert line is not None, f"no limit line for {field}"
    assert f"{max_len} karakter" in line


def test_prompt_states_item_counts():
    limits = analyzer.reply_limits_text()
    assert f"en fazla {analyzer.REPLY_MAX_ITEMS} madde" in limits
    assert f"en fazla {analyzer.REPLY_MAX_TAGS} etiket" in limits


def test_validator_uses_the_same_limits():
    base = {
        "summary": "Özet.", "analyst_note": "", "key_findings": [],
        "prioritized_recommendations": [], "tags": [], "ai_confidence": 0.5,
        "requires_human_review": False, "why_malicious": [], "why_benign": [],
        "weak_signals": [], "interpreted_fields": [], "skipped_fields": [],
    }
    ok = dict(base, why_benign=["b" * analyzer.REPLY_ITEM_MAX_LEN])
    analyzer._validated_reply(json.dumps(ok))
    with pytest.raises(analyzer._InvalidReply):
        analyzer._validated_reply(json.dumps(dict(base, why_benign=["b" * (analyzer.REPLY_ITEM_MAX_LEN + 1)])))
    with pytest.raises(analyzer._InvalidReply):
        analyzer._validated_reply(json.dumps(dict(base, summary="s" * (analyzer.REPLY_SUMMARY_MAX_LEN + 1))))
