"""
Users' provider API keys are encrypted at rest with AES-256-GCM.

The ciphertext is bound to (user, provider): a row copied to another user or
provider does not decrypt. A missing or malformed encryption key disables
the feature instead of storing anything in clear.
"""
from __future__ import annotations

import base64
import secrets

import pytest

from ioc_enricher.web.api.security.provider_key_vault import (
    ProviderKeyVault,
    VaultError,
    build_vault,
    generate_key,
)
from ioc_enricher.web.settings import WebSettings

_SECRET = "vt-" + secrets.token_hex(24)


@pytest.fixture()
def vault() -> ProviderKeyVault:
    return ProviderKeyVault(base64.urlsafe_b64decode(generate_key()))


def test_round_trip(vault):
    nonce, ciphertext = vault.encrypt(7, "virustotal", _SECRET)
    assert _SECRET.encode() not in ciphertext
    assert vault.decrypt(7, "virustotal", nonce, ciphertext) == _SECRET


def test_nonce_is_fresh_each_time(vault):
    a = vault.encrypt(7, "virustotal", _SECRET)
    b = vault.encrypt(7, "virustotal", _SECRET)
    assert a[0] != b[0] and a[1] != b[1]


@pytest.mark.parametrize("user_id,provider", [(8, "virustotal"), (7, "shodan")])
def test_ciphertext_is_bound_to_user_and_provider(vault, user_id, provider):
    nonce, ciphertext = vault.encrypt(7, "virustotal", _SECRET)
    with pytest.raises(VaultError):
        vault.decrypt(user_id, provider, nonce, ciphertext)


def test_tampering_is_detected(vault):
    nonce, ciphertext = vault.encrypt(7, "virustotal", _SECRET)
    tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    with pytest.raises(VaultError):
        vault.decrypt(7, "virustotal", nonce, tampered)


def test_wrong_key_does_not_decrypt(vault):
    nonce, ciphertext = vault.encrypt(7, "virustotal", _SECRET)
    other = ProviderKeyVault(base64.urlsafe_b64decode(generate_key()))
    with pytest.raises(VaultError):
        other.decrypt(7, "virustotal", nonce, ciphertext)


def test_key_must_be_32_bytes():
    with pytest.raises(VaultError):
        ProviderKeyVault(b"short")


@pytest.mark.parametrize("value", [None, "", "not base64 !!", base64.urlsafe_b64encode(b"x" * 16).decode()])
def test_build_vault_fails_closed(value):
    assert build_vault(WebSettings(provider_key_encryption_key=value)) is None


def test_build_vault_with_valid_key():
    assert isinstance(build_vault(WebSettings(provider_key_encryption_key=generate_key())), ProviderKeyVault)


def test_encryption_key_not_in_settings_repr():
    key = generate_key()
    assert key not in repr(WebSettings(provider_key_encryption_key=key))
