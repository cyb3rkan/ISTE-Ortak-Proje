"""
JWT support for two-factor sign-in.

* The ``mfa`` token (password verified, second factor pending) has its own
  type and audience: it is never accepted as an access or refresh token, nor
  by a decode that does not ask for it explicitly.
* Access and refresh tokens carry an ``mfa`` claim saying whether the session
  passed a second factor; administrator routes can require it.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

import pytest

from ioc_enricher.web.api.security.jwt_tokens import (
    ACCESS_TOKEN_TYPE,
    MFA_TOKEN_TYPE,
    REFRESH_TOKEN_TYPE,
    TokenError,
    create_access_token,
    create_mfa_token,
    create_refresh_token,
    decode_token,
)

_SECRET = secrets.token_hex(32)


def _mfa_token(**extra) -> str:
    token, _ = create_mfa_token(subject="ayse", role="admin", secret=_SECRET, **extra)
    return token


def test_mfa_token_round_trips_with_its_own_type() -> None:
    decoded = decode_token(_mfa_token(credential="cfp1"), secret=_SECRET,
                           expected_type=MFA_TOKEN_TYPE)
    assert (decoded.subject, decoded.token_type, decoded.credential) == ("ayse", "mfa", "cfp1")


@pytest.mark.parametrize("expected", [ACCESS_TOKEN_TYPE, REFRESH_TOKEN_TYPE, None])
def test_mfa_token_is_never_an_access_or_refresh_token(expected) -> None:
    with pytest.raises(TokenError):
        decode_token(_mfa_token(), secret=_SECRET, expected_type=expected)


@pytest.mark.parametrize("factory", [create_access_token, create_refresh_token])
def test_session_tokens_are_never_mfa_tokens(factory) -> None:
    token, _ = factory(subject="ayse", role="admin", secret=_SECRET)
    with pytest.raises(TokenError):
        decode_token(token, secret=_SECRET, expected_type=MFA_TOKEN_TYPE)


def test_mfa_token_lives_five_minutes() -> None:
    decoded = decode_token(_mfa_token(), secret=_SECRET, expected_type=MFA_TOKEN_TYPE)
    remaining = decoded.expires_at - datetime.now(timezone.utc)
    assert timedelta(minutes=4) < remaining <= timedelta(minutes=5)


@pytest.mark.parametrize("factory, kind", [
    (create_access_token, ACCESS_TOKEN_TYPE), (create_refresh_token, REFRESH_TOKEN_TYPE),
])
def test_session_tokens_record_whether_a_second_factor_was_passed(factory, kind) -> None:
    with_mfa, _ = factory(subject="ayse", role="admin", secret=_SECRET, mfa=True)
    without, _ = factory(subject="ayse", role="admin", secret=_SECRET)
    assert decode_token(with_mfa, secret=_SECRET, expected_type=kind).mfa is True
    assert decode_token(without, secret=_SECRET, expected_type=kind).mfa is False
