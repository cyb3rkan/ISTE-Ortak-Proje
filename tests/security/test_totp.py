"""
TOTP (RFC 6238) primitives used for administrator two-factor sign-in.

The reference values are the SHA-1 test vectors of RFC 6238 Appendix B
(secret "12345678901234567890"), cut to the 6 digits authenticator apps use.
"""
from __future__ import annotations

import base64
import re
from urllib.parse import parse_qs, urlparse

import pytest

from ioc_enricher.web.api.security import totp

_RFC_SECRET = base64.b32encode(b"12345678901234567890").decode("ascii")

_RFC_VECTORS = [
    (59, "287082"),
    (1111111109, "081804"),
    (1111111111, "050471"),
    (1234567890, "005924"),
    (2000000000, "279037"),
    (20000000000, "353130"),
]


@pytest.mark.parametrize("at, code", _RFC_VECTORS)
def test_rfc6238_sha1_vectors(at: int, code: str) -> None:
    assert totp.code_at(_RFC_SECRET, at) == code


def test_matching_step_accepts_the_current_code() -> None:
    now = 1_800_000_000
    code = totp.code_at(_RFC_SECRET, now)
    assert totp.matching_step(_RFC_SECRET, code, now) == now // 30


@pytest.mark.parametrize("offset", [-30, 30])
def test_matching_step_tolerates_one_step_of_clock_drift(offset: int) -> None:
    now = 1_800_000_000
    code = totp.code_at(_RFC_SECRET, now + offset)
    assert totp.matching_step(_RFC_SECRET, code, now) == (now + offset) // 30


@pytest.mark.parametrize("offset", [-60, 60, 3600])
def test_matching_step_rejects_codes_outside_the_window(offset: int) -> None:
    now = 1_800_000_000
    code = totp.code_at(_RFC_SECRET, now + offset)
    assert totp.matching_step(_RFC_SECRET, code, now) is None


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", "12 345", "１２３４５６"])
def test_matching_step_rejects_malformed_codes(code: str) -> None:
    assert totp.matching_step(_RFC_SECRET, code, 1_800_000_000) is None


def test_matching_step_rejects_a_malformed_secret() -> None:
    assert totp.matching_step("not base32 !!", "123456", 1_800_000_000) is None


def test_generated_secrets_are_160_bit_base32_and_unique() -> None:
    secrets = {totp.generate_secret() for _ in range(50)}
    assert len(secrets) == 50
    for secret in secrets:
        assert re.fullmatch(r"[A-Z2-7]{32}", secret)
        assert totp.is_valid_secret(secret)


@pytest.mark.parametrize("secret", ["", "ABC", "1" * 32, "A" * 25, "not base32 !!"])
def test_short_or_malformed_secrets_are_invalid(secret: str) -> None:
    """Fewer than 128 bits, or not base32, is refused (RFC 4226 minimum)."""
    assert not totp.is_valid_secret(secret)


def test_secret_check_ignores_case_spaces_and_padding() -> None:
    spaced = " ".join(_RFC_SECRET[i:i + 4] for i in range(0, 32, 4)).lower()
    assert totp.is_valid_secret(spaced)
    assert totp.code_at(spaced, 59) == "287082"


def test_otpauth_uri_names_issuer_and_account() -> None:
    uri = totp.otpauth_uri(_RFC_SECRET, "ayse")
    parsed = urlparse(uri)
    assert parsed.scheme == "otpauth" and parsed.netloc == "totp"
    assert parsed.path == "/IOC%20Enricher:ayse"
    query = parse_qs(parsed.query)
    assert query["secret"] == [_RFC_SECRET]
    assert query["issuer"] == ["IOC Enricher"]
    assert query["digits"] == ["6"] and query["period"] == ["30"]
    assert query["algorithm"] == ["SHA1"]


def test_otpauth_uri_escapes_the_account_label() -> None:
    uri = totp.otpauth_uri(_RFC_SECRET, "a:b c&d")
    assert "a%3Ab%20c%26d" in uri


def test_recovery_codes_are_distinct_and_well_formed() -> None:
    codes = totp.generate_recovery_codes()
    assert len(codes) == 10 == len(set(codes))
    for code in codes:
        assert re.fullmatch(r"[a-z2-9]{5}-[a-z2-9]{5}", code)
        assert totp.normalize_recovery_code(code) == code.replace("-", "")


@pytest.mark.parametrize(
    "raw, normal",
    [("ABCDE-FGH23", "abcdefgh23"), (" abcde fgh23 ", "abcdefgh23"), ("abcdefgh23", "abcdefgh23")],
)
def test_recovery_code_input_is_normalised(raw: str, normal: str) -> None:
    assert totp.normalize_recovery_code(raw) == normal


@pytest.mark.parametrize("raw", ["", "abc", "abcde-fghij-k", "abcde_fgh!j", "x" * 200])
def test_malformed_recovery_codes_normalise_to_none(raw: str) -> None:
    assert totp.normalize_recovery_code(raw) is None


def test_cli_prints_a_usable_secret(capsys) -> None:
    totp.main([])
    out = capsys.readouterr().out
    match = re.search(r"IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET=([A-Z2-7]{32})", out)
    assert match and totp.is_valid_secret(match.group(1))
    assert "otpauth://totp/" in out
