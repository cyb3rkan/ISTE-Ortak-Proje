"""
Common / breached passwords are refused at registration and reset.

The 12-character minimum alone accepts ``Password1234!`` or
``123456789012``; the policy in ``security.password_policy`` closes that gap
offline (no breach API — passwords never leave the server).
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from ioc_enricher.web.api.routers.accounts import RegisterRequest, ResetPasswordRequest
from ioc_enricher.web.api.security.password_policy import common_password_problem

_WEAK = [
    "123456789012", "1234567890123", "098765432109", "password1234", "Password1234!",
    "P@ssw0rd1234", "PASSWORD12345", "Parola2024!!", "şifre1234567!", "Qwerty123456",
    "qwertyuiop12", "qwertyuiopas", "asdfghjkl;'#", "abcdefghijkl", "zyxwvutsrqpo",
    "aaaaaaaaaaaa", "abababababab", "1q2w3e4r5t6y", "galatasaray1905", "iloveyou1234",
    "Welcome2024!", "!!Admin2024!!", "839201746583", "1111-2222-3333",
]

_STRONG = [
    "Gu7lu-ve-uzun-parola", "correct-horse-battery-staple", "Kirmizi.Elma!Agac9",
    "vX9#qL2!mZ7@tR4", "denizkenarinda-kahve-2024", "Passport-Lighthouse-71",
]


@pytest.mark.parametrize("password", _WEAK)
def test_common_passwords_are_flagged(password: str) -> None:
    assert common_password_problem(password)


@pytest.mark.parametrize("password", _STRONG)
def test_reasonable_passwords_pass(password: str) -> None:
    assert common_password_problem(password) is None


def test_reason_never_contains_the_password() -> None:
    reason = common_password_problem("Password1234!")
    assert reason and "Password1234" not in reason


def test_register_rejects_common_password() -> None:
    with pytest.raises(ValidationError) as exc:
        RegisterRequest(username="ayse", email="ayse@example.com", password="Password1234!")
    assert "Password1234" not in str(exc.value.errors(include_input=False))


def test_register_accepts_reasonable_password() -> None:
    RegisterRequest(username="ayse", email="ayse@example.com", password="Gu7lu-ve-uzun-parola")


def test_reset_rejects_common_password() -> None:
    with pytest.raises(ValidationError):
        ResetPasswordRequest(email="ayse@example.com", code="12345678", new_password="123456789012")
