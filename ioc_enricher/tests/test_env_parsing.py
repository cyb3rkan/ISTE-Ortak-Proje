"""
Numeric settings from the environment: one consistent rule everywhere.

* An unparsable value never crashes the import; the documented default is
  used instead, and a warning names the variable (never its value).
* Values are clamped to a sane range.
* The web settings (``web.settings``) follow the same rule.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ioc_enricher.utils import config as cfg
from ioc_enricher.web import settings as web_settings

# Directory that holds the importable ``ioc_enricher`` package (works with or
# without ``pip install -e .``).
_PACKAGE_PARENT = Path(__file__).resolve().parents[1]


class TestHelpers:
    def test_int_unset_uses_default(self, monkeypatch) -> None:
        monkeypatch.delenv("IOC_TEST_INT", raising=False)
        assert cfg._env_int("IOC_TEST_INT", 7, 1, 10) == 7

    def test_int_blank_uses_default_without_warning(self, monkeypatch, caplog) -> None:
        monkeypatch.setenv("IOC_TEST_INT", "  ")
        with caplog.at_level(logging.WARNING):
            assert cfg._env_int("IOC_TEST_INT", 7, 1, 10) == 7
        assert not caplog.records

    def test_int_invalid_warns_with_name_not_value(self, monkeypatch, caplog) -> None:
        monkeypatch.setenv("IOC_TEST_INT", "seven-secret")
        with caplog.at_level(logging.WARNING):
            assert cfg._env_int("IOC_TEST_INT", 7, 1, 10) == 7
        text = caplog.text
        assert "IOC_TEST_INT" in text
        assert "seven-secret" not in text

    def test_int_clamped(self, monkeypatch) -> None:
        monkeypatch.setenv("IOC_TEST_INT", "500")
        assert cfg._env_int("IOC_TEST_INT", 7, 1, 10) == 10
        monkeypatch.setenv("IOC_TEST_INT", "-3")
        assert cfg._env_int("IOC_TEST_INT", 7, 1, 10) == 1

    def test_float_invalid_and_nan_use_default(self, monkeypatch, caplog) -> None:
        for raw in ("abc", "nan"):
            monkeypatch.setenv("IOC_TEST_FLOAT", raw)
            with caplog.at_level(logging.WARNING):
                assert cfg._env_float("IOC_TEST_FLOAT", 0.5, 0.0, 1.0) == 0.5
        assert "IOC_TEST_FLOAT" in caplog.text


def _config_values(env: dict) -> dict:
    """Import Config in a fresh interpreter (Config reads env at import)."""
    script = (
        "import json; from ioc_enricher.utils.config import Config as C; "
        "print(json.dumps({k: getattr(C, k) for k in ("
        "'CACHE_TTL_HOURS','REQUEST_TIMEOUT','MAX_CONCURRENT_REQUESTS',"
        "'GROQ_MAX_TOKENS','GROQ_TEMPERATURE','GROQ_TIMEOUT_SECONDS',"
        "'SCORE_LOW_MAX','SCORE_MEDIUM_MAX','SCORE_HIGH_MAX',"
        "'HUMAN_REVIEW_MIN','HUMAN_REVIEW_MAX')}))"
    )
    full_env = {**os.environ, "IOC_ENRICHER_DOTENV": "0", "LOG_FILE": "", **env}
    out = subprocess.run(
        [sys.executable, "-c", script],
        cwd=_PACKAGE_PARENT, env=full_env, capture_output=True, text=True, timeout=60,
    )
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout.strip().splitlines()[-1])


_NUMERIC_VARS = (
    "CACHE_TTL_HOURS", "REQUEST_TIMEOUT", "MAX_CONCURRENT_REQUESTS",
    "GROQ_MAX_TOKENS", "GROQ_TEMPERATURE", "GROQ_TIMEOUT_SECONDS",
    "SCORE_LOW_MAX", "SCORE_MEDIUM_MAX", "SCORE_HIGH_MAX",
    "HUMAN_REVIEW_MIN", "HUMAN_REVIEW_MAX",
)


def test_config_import_survives_invalid_numbers() -> None:
    defaults = _config_values({name: "" for name in _NUMERIC_VARS})
    broken = _config_values({name: "not-a-number" for name in _NUMERIC_VARS})
    assert broken == defaults


def test_groq_answer_budget_default_fits_a_real_comment() -> None:
    # A real comment took 2064 completion tokens; a cut-off reply is rejected.
    # Free plan: 8000 tokens a minute for prompt and answer together, and that
    # comment's prompt took 3941.
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    source = (root / "ioc_enricher/ioc_enricher/utils/config.py").read_text(encoding="utf-8")
    default = int(re.search(r'_env_int\("GROQ_MAX_TOKENS", (\d+)', source).group(1))
    assert default == 3000
    assert 2064 < default and 3941 + default <= 8000
    example = (root / ".env.example").read_text(encoding="utf-8")
    assert f"GROQ_MAX_TOKENS={default}\n" in example
    for doc in ("docs/tr/features/ai-analysis.md", "docs/en/features/ai-analysis.md"):
        assert f"| `GROQ_MAX_TOKENS` | `{default}` |" in (root / doc).read_text(encoding="utf-8")


def test_config_values_are_clamped() -> None:
    values = _config_values({
        "REQUEST_TIMEOUT": "0", "MAX_CONCURRENT_REQUESTS": "100000",
        "GROQ_TEMPERATURE": "9", "SCORE_HIGH_MAX": "1000",
    })
    assert values["REQUEST_TIMEOUT"] >= 1
    assert values["MAX_CONCURRENT_REQUESTS"] <= 64
    assert values["GROQ_TEMPERATURE"] <= 2.0
    assert values["SCORE_HIGH_MAX"] <= 100


def test_web_settings_invalid_int_warns_and_uses_default(monkeypatch, caplog) -> None:
    monkeypatch.setenv("IOC_WEB_RATE_LIMIT_PER_MIN", "lots-secret")
    with caplog.at_level(logging.WARNING):
        settings = web_settings.load_settings()
    assert settings.rate_limit_per_minute == 30
    assert "IOC_WEB_RATE_LIMIT_PER_MIN" in caplog.text
    assert "lots-secret" not in caplog.text


@pytest.mark.parametrize("raw", ["", "  "])
def test_web_settings_blank_int_is_silent(monkeypatch, caplog, raw) -> None:
    monkeypatch.setenv("IOC_WEB_RATE_LIMIT_PER_MIN", raw)
    with caplog.at_level(logging.WARNING):
        assert web_settings.load_settings().rate_limit_per_minute == 30
    assert "IOC_WEB_RATE_LIMIT_PER_MIN" not in caplog.text
