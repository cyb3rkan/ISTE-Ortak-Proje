"""
Argon2 password helper: rehash detection and the hash-generation CLI.

* ``needs_rehash`` flags hashes made with weaker (older) parameters so a
  successful login can upgrade them.
* The CLI never takes the password as a command-line argument — argv ends up
  in shell history and process listings. It prompts (TTY) or reads stdin.
"""
from __future__ import annotations

import io

import pytest
from argon2 import PasswordHasher

from ioc_enricher.web.api.security import password as pw


def test_hash_and_verify_roundtrip() -> None:
    stored = pw.hash_password("correct horse battery staple")
    assert stored.startswith("$argon2id$")
    assert pw.verify_password("correct horse battery staple", stored)
    assert not pw.verify_password("wrong", stored)


@pytest.mark.parametrize("value", ["", None, 123])
def test_hash_password_rejects_empty_or_non_string(value) -> None:
    with pytest.raises(ValueError):
        pw.hash_password(value)  # type: ignore[arg-type]


@pytest.mark.parametrize("stored", ["", "not-a-hash", "$argon2id$garbage"])
def test_verify_password_never_raises_on_bad_hash(stored: str) -> None:
    assert pw.verify_password("anything", stored) is False


def test_verify_password_false_for_empty_password() -> None:
    assert pw.verify_password("", pw.hash_password("x" * 12)) is False


def test_needs_rehash_false_for_current_parameters() -> None:
    assert pw.needs_rehash(pw.hash_password("a-long-enough-password")) is False


def test_needs_rehash_true_for_weaker_parameters() -> None:
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash("p" * 12)
    assert pw.needs_rehash(weak) is True


@pytest.mark.parametrize("stored", ["", "not-a-hash"])
def test_needs_rehash_false_for_unparseable_hash(stored: str) -> None:
    # Not a reason to rewrite anything: verification already failed for it.
    assert pw.needs_rehash(stored) is False


def test_cli_refuses_password_argument(capsys) -> None:
    assert pw._cli(["password", "SecretOnTheCommandLine"]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "SecretOnTheCommandLine" not in err


def test_cli_reads_password_from_stdin(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("piped-password-value\n"))
    assert pw._cli(["password"]) == 0
    out, err = capsys.readouterr()
    stored = out.strip()
    assert pw.verify_password("piped-password-value", stored)
    assert "piped-password-value" not in out + err


def test_cli_prompts_on_a_terminal(monkeypatch, capsys) -> None:
    class _Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr("sys.stdin", _Tty())
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "typed-password-value")
    assert pw._cli(["password"]) == 0
    assert pw.verify_password("typed-password-value", capsys.readouterr().out.strip())


def test_cli_rejects_empty_password(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    assert pw._cli(["password"]) == 2
    assert capsys.readouterr().out == ""
