"""
Setting up the bootstrap administrator's second factor from the command line.

The project draws no QR code (no extra dependency), so the secret is typed
into an authenticator app as a "setup key". Before this change the tool printed
two English lines and a long ``otpauth://`` URI, and there was no way to check
the phone before trying to sign in — a phone without the account just showed
"code invalid or expired" at login.

Now ``python -m ioc_enricher.web.api.security.totp`` prints step-by-step
instructions with the key in 4-character groups, and ``--verify`` checks the
code an app shows against the configured secret: it says only whether they
match and never prints the secret or the expected code.
"""
from __future__ import annotations

import re
import time

import pytest

from ioc_enricher.web.api.security import totp

_ENV = "IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET"


@pytest.fixture()
def configured(monkeypatch) -> str:
    secret = totp.generate_secret()
    monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")  # never read a developer .env
    monkeypatch.setenv(_ENV, secret)
    return secret


def _answer(monkeypatch, text: str) -> None:
    monkeypatch.setattr("builtins.input", lambda _prompt="": text)


# --- generating a secret ----------------------------------------------------------------

def test_generation_explains_how_to_add_the_key_to_a_phone(capsys) -> None:
    totp.main([])
    out = capsys.readouterr().out
    secret = re.search(rf"{_ENV}=([A-Z2-7]+)", out).group(1)

    # The key in readable groups, exactly the secret once spaces are removed.
    grouped = re.search(r"Kurulum anahtarı:\s*([A-Z2-7 ]+)\n", out).group(1).strip()
    assert re.fullmatch(r"([A-Z2-7]{4} )*[A-Z2-7]{1,4}", grouped)
    assert grouped.replace(" ", "") == secret
    for hint in ("kimlik doğrulayıcı", "zaman tabanlı", "6 hane", "30 saniye", "--verify"):
        assert hint in out.lower()
    assert "otpauth://totp/" in out


# --- verifying a phone ------------------------------------------------------------------

def test_verify_accepts_the_current_code(configured, monkeypatch, capsys) -> None:
    code = totp.code_at(configured, time.time())
    _answer(monkeypatch, code)
    assert totp.main(["--verify"]) == 0
    out = capsys.readouterr().out
    assert "eşleşti" in out.lower()
    assert configured not in out and code not in out


def test_verify_accepts_a_code_typed_with_a_space(configured, monkeypatch) -> None:
    code = totp.code_at(configured, time.time())
    _answer(monkeypatch, f"{code[:3]} {code[3:]}")
    assert totp.main(["--verify"]) == 0


def test_verify_rejects_a_wrong_code_with_hints(configured, monkeypatch, capsys) -> None:
    right = totp.code_at(configured, time.time())
    wrong = f"{(int(right) + 500_000) % 1_000_000:06d}"
    _answer(monkeypatch, wrong)
    assert totp.main(["--verify"]) == 1
    out = capsys.readouterr().out
    assert "eşleşmedi" in out.lower()
    assert "saat" in out.lower()  # the phone's clock is a common cause
    assert configured not in out and right not in out


def test_verify_rejects_a_malformed_code(configured, monkeypatch, capsys) -> None:
    _answer(monkeypatch, "12ab")
    assert totp.main(["--verify"]) == 1
    assert "6 hane" in capsys.readouterr().out.lower()


def test_verify_without_a_configured_secret(monkeypatch, capsys) -> None:
    monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")
    monkeypatch.delenv(_ENV, raising=False)
    _answer(monkeypatch, "123456")
    assert totp.main(["--verify"]) == 2
    assert _ENV in capsys.readouterr().out


def test_verify_with_an_unusable_secret(monkeypatch, capsys) -> None:
    monkeypatch.setenv("IOC_ENRICHER_DOTENV", "0")
    monkeypatch.setenv(_ENV, "TOO-SHORT")
    _answer(monkeypatch, "123456")
    assert totp.main(["--verify"]) == 2
    assert "TOO-SHORT" not in capsys.readouterr().out
