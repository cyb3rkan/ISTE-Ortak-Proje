"""
Secret-redaction tests for the AI provider layer (Groq / OpenAI).

These assert that an AI provider API key — should it ever reach a log line —
is scrubbed by the central ``_ScrubFilter`` before the record is emitted.

The filter is the last line of defence: application code is expected not to
log keys at all, but a defence-in-depth scrubber must still catch accidents.
"""
from __future__ import annotations

import logging

from ioc_enricher.utils.logger import _SECRET_PATTERNS, _ScrubFilter


def _scrub(message: str, *args: object) -> str:
    """Run a message (and optional %-args) through the scrub filter."""
    record = logging.LogRecord(
        name="ioc_enricher.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=message,
        args=args,
        exc_info=None,
    )
    _ScrubFilter().filter(record)
    return record.getMessage()


class TestGroqKeyRedaction:
    def test_groq_api_key_in_message_is_redacted(self) -> None:
        leaked = _scrub("config loaded GROQ_API_KEY=gsk-SUPER-SECRET-VALUE")
        assert "gsk-SUPER-SECRET-VALUE" not in leaked
        assert "REDACTED" in leaked

    def test_openai_api_key_in_message_is_redacted(self) -> None:
        leaked = _scrub("OPENAI_API_KEY=sk-SUPER-SECRET-VALUE used")
        assert "sk-SUPER-SECRET-VALUE" not in leaked
        assert "REDACTED" in leaked

    def test_generic_api_key_form_is_redacted(self) -> None:
        leaked = _scrub("api_key: gsk-ANOTHER-SECRET")
        assert "gsk-ANOTHER-SECRET" not in leaked

    def test_secret_in_percent_arg_is_redacted(self) -> None:
        # Keys passed as %-style args must also be scrubbed.
        leaked = _scrub("loading %s", "GROQ_API_KEY=gsk-ARG-SECRET")
        assert "gsk-ARG-SECRET" not in leaked

    def test_non_secret_text_is_left_intact(self) -> None:
        msg = _scrub("AI layer initialised — provider=groq model=llama-3.1-8b-instant")
        # Provider name, model and base-url are NOT secrets — keep them readable.
        assert "provider=groq" in msg
        assert "llama-3.1-8b-instant" in msg

    def test_base_url_is_not_treated_as_secret(self) -> None:
        msg = _scrub("base_url=https://api.groq.com/openai/v1")
        assert "api.groq.com/openai/v1" in msg

    def test_pattern_matches_groq_key_name(self) -> None:
        # Regression guard: the regex explicitly recognises the groq key name.
        assert _SECRET_PATTERNS.search("GROQ_API_KEY=x") is not None
        assert _SECRET_PATTERNS.search("groq-api-key: x") is not None
