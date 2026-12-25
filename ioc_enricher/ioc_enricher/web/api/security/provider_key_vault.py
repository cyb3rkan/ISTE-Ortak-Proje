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

Each stored key also carries a *fingerprint* — HMAC-SHA256 over the provider
and the key, with a key derived from (never equal to) the encryption key — so
the database can refuse the same key on a second account (ciphertexts cannot
be compared: every encryption uses a fresh nonce). The fingerprint is one-way
and keyed: the database alone cannot confirm whether a given key is stored.

Neither the encryption key nor a plaintext API key is logged or returned.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import logging
import os
import secrets
from typing import Any, Dict, Optional, Tuple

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
        self._fingerprint_key = hmac.new(
            bytes(key), b"ioc-enricher-provider-key-fingerprint-v1", hashlib.sha256
        ).digest()

    def __repr__(self) -> str:  # never expose key material
        return "ProviderKeyVault(<key hidden>)"

    def fingerprint(self, provider: str, api_key: str) -> str:
        """Keyed one-way fingerprint of *api_key* for *provider* (hex)."""
        message = f"{provider}{api_key}".encode("utf-8")
        return hmac.new(self._fingerprint_key, message, hashlib.sha256).hexdigest()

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


def backfill_provider_key_fingerprints(store: Any, vault: ProviderKeyVault) -> Dict[str, int]:
    """
    Give keys stored before fingerprints existed their fingerprint, so they
    count for uniqueness too. Idempotent; run at start-up. A key already held
    by another account (stored before the rule) is left without one and
    counted — both accounts keep working; it is reported, never decrypted to
    the log. Returns the counts.
    """
    counts = {"fingerprinted": 0, "duplicates": 0, "undecryptable": 0}
    for row in store.provider_keys_without_fingerprint():
        try:
            api_key = vault.decrypt(row.user_id, row.provider, row.nonce, row.ciphertext)
        except VaultError:
            counts["undecryptable"] += 1
            continue
        if store.set_provider_key_fingerprint(
            row.user_id, row.provider, vault.fingerprint(row.provider, api_key)
        ):
            counts["fingerprinted"] += 1
        else:
            counts["duplicates"] += 1
    if counts["duplicates"] or counts["undecryptable"]:
        log.warning(
            "provider-key-fingerprint-backfill: %d duplicate key(s) across accounts, "
            "%d undecryptable key(s) left without a fingerprint",
            counts["duplicates"], counts["undecryptable"],
        )
    return counts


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
