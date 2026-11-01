"""
Encryption at rest for users' own provider API keys (AES-256-GCM).

The 32-byte key comes from ``IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY``
(URL-safe base64). Generate one with::

    python -c "from ioc_enricher.web.api.security.provider_key_vault import generate_key; print(generate_key())"

Every ciphertext is bound to its (user id, provider) pair through the GCM
associated data, so a row copied to another account or provider fails to
decrypt instead of handing one user's key to another. A missing or malformed
encryption key disables the feature (:func:`build_vault` returns ``None``);
nothing is ever stored in clear.

Neither the encryption key nor a plaintext API key is logged or returned.
"""
from __future__ import annotations

import base64
import binascii
import logging
import os
import secrets
from typing import Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ...settings import WebSettings

log = logging.getLogger("ioc_enricher.web.auth")

_KEY_BYTES = 32
_NONCE_BYTES = 12


class VaultError(Exception):
    """A key cannot be used, or a ciphertext does not decrypt (tampered,
    wrong key, or bound to another user / provider)."""


def generate_key() -> str:
    """A fresh encryption key, URL-safe base64 (for the env variable)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(_KEY_BYTES)).decode("ascii")


def _aad(user_id: int, provider: str) -> bytes:
    return f"ioc-enricher-provider-key:v1:{user_id}:{provider}".encode("utf-8")


class ProviderKeyVault:
    """Encrypt / decrypt provider API keys for one encryption key."""

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != _KEY_BYTES:
            raise VaultError("encryption key must be 32 bytes")
        self._aead = AESGCM(bytes(key))

    def __repr__(self) -> str:  # never expose key material
        return "ProviderKeyVault(<key hidden>)"

    def encrypt(self, user_id: int, provider: str, plaintext: str) -> Tuple[bytes, bytes]:
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = self._aead.encrypt(nonce, plaintext.encode("utf-8"), _aad(user_id, provider))
        return nonce, ciphertext

    def decrypt(self, user_id: int, provider: str, nonce: bytes, ciphertext: bytes) -> str:
        try:
            plaintext = self._aead.decrypt(nonce, ciphertext, _aad(user_id, provider))
        except (InvalidTag, ValueError) as exc:
            raise VaultError("provider key does not decrypt") from exc
        return plaintext.decode("utf-8")

    # TOTP secrets of administrator two-factor sign-in: same key, separate
    # AAD, so a provider-key ciphertext never decrypts as an MFA secret (or
    # one account's secret as another's).

    def encrypt_mfa_secret(self, user_id: int, secret: str) -> Tuple[bytes, bytes]:
        nonce = os.urandom(_NONCE_BYTES)
        return nonce, self._aead.encrypt(nonce, secret.encode("utf-8"), _mfa_aad(user_id))

    def decrypt_mfa_secret(self, user_id: int, nonce: bytes, ciphertext: bytes) -> str:
        try:
            plaintext = self._aead.decrypt(nonce, ciphertext, _mfa_aad(user_id))
        except (InvalidTag, ValueError) as exc:
            raise VaultError("MFA secret does not decrypt") from exc
        return plaintext.decode("utf-8")


def _mfa_aad(user_id: int) -> bytes:
    return f"ioc-enricher-mfa:v1:{user_id}".encode("utf-8")


def build_vault(settings: WebSettings) -> Optional[ProviderKeyVault]:
    """The configured vault, or ``None`` (feature off) — never a weak one."""
    raw = settings.provider_key_encryption_key
    if not raw:
        return None
    try:
        key = base64.urlsafe_b64decode(raw.encode("ascii"))
        return ProviderKeyVault(key)
    except (binascii.Error, ValueError, UnicodeEncodeError, VaultError):
        log.error(
            "provider-keys-disabled: IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY is not a "
            "URL-safe base64 encoding of 32 bytes; users cannot store provider keys."
        )
        return None
