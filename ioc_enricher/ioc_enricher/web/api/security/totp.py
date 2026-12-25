"""
TOTP (RFC 6238) for administrator two-factor sign-in — standard library only.

Parameters are the ones every authenticator app understands: HMAC-SHA1,
30-second steps, 6 digits. A code is accepted for the current step and one
step either side (clock drift); the caller records the matched step so the
same code cannot be used twice.

Recovery codes are 10 random characters (about 50 bits each) shown once at
activation; only an HMAC digest of each is stored.

Run ``python -m ioc_enricher.web.api.security.totp`` to generate a secret
for the env bootstrap administrator (``IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET``),
with instructions for adding it to an authenticator app, and
``... totp --verify`` to check the code a phone shows against the configured
secret. Secrets and codes are never logged by this module.
"""
from __future__ import annotations

import argparse
import base64
import os
import binascii
import hashlib
import hmac
import re
import secrets
import struct
import sys
import time
from typing import List, Optional, Sequence
from urllib.parse import quote, urlencode

ISSUER = "IOC Enricher"
STEP_SECONDS = 30
DIGITS = 6
#: Steps accepted either side of the current one.
DRIFT_STEPS = 1
#: Generated secret size (RFC 4226 recommends 160 bits) and accepted minimum.
SECRET_BYTES = 20
MIN_SECRET_BYTES = 16

RECOVERY_CODE_COUNT = 10
_RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i
_RECOVERY_HALF = 5
_RECOVERY_RE = re.compile(rf"^[a-z2-9]{{{2 * _RECOVERY_HALF}}}$")
_CODE_RE = re.compile(rf"^[0-9]{{{DIGITS}}}$")


def _decode_secret(secret: str) -> Optional[bytes]:
    """The key bytes of a base32 *secret* (case, spaces, padding ignored)."""
    if not isinstance(secret, str):
        return None
    cleaned = re.sub(r"\s+", "", secret).upper().rstrip("=")
    if not cleaned or not re.fullmatch(r"[A-Z2-7]+", cleaned):
        return None
    try:
        key = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except (binascii.Error, ValueError):
        return None
    return key if len(key) >= MIN_SECRET_BYTES else None


def is_valid_secret(secret: str) -> bool:
    """True when *secret* is base32 with at least 128 bits of key."""
    return _decode_secret(secret) is not None


def generate_secret() -> str:
    """A new random 160-bit secret, base32 without padding."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii").rstrip("=")


def _hotp(key: bytes, counter: int) -> str:
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 10 ** DIGITS:0{DIGITS}d}"


def code_at(secret: str, at: float) -> str:
    """The code for *secret* at Unix time *at* (raises on a bad secret)."""
    key = _decode_secret(secret)
    if key is None:
        raise ValueError("invalid TOTP secret")
    return _hotp(key, int(at) // STEP_SECONDS)


def matching_step(secret: str, code: str, now: Optional[float] = None) -> Optional[int]:
    """
    The time step *code* belongs to, within the drift window around *now*,
    or ``None``. Every candidate is compared (constant time), so the timing
    does not tell which step matched.
    """
    key = _decode_secret(secret)
    if key is None or not isinstance(code, str) or not _CODE_RE.fullmatch(code):
        return None
    current = int(time.time() if now is None else now) // STEP_SECONDS
    matched: Optional[int] = None
    for step in range(current - DRIFT_STEPS, current + DRIFT_STEPS + 1):
        if hmac.compare_digest(_hotp(key, step), code) and matched is None:
            matched = step
    return matched


def otpauth_uri(secret: str, account: str, issuer: str = ISSUER) -> str:
    """The ``otpauth://`` URI an authenticator app imports (QR or by hand)."""
    label = quote(f"{issuer}:{account}", safe="")
    # The issuer/account separator stays readable for apps that split on it.
    label = label.replace("%3A", ":", 1)
    query = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": DIGITS,
            "period": STEP_SECONDS,
        },
        quote_via=quote,
    )
    return f"otpauth://totp/{label}?{query}"


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> List[str]:
    """*count* distinct one-time recovery codes, formatted ``abcde-fghij``."""
    codes: List[str] = []
    while len(codes) < count:
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(2 * _RECOVERY_HALF))
        code = f"{raw[:_RECOVERY_HALF]}-{raw[_RECOVERY_HALF:]}"
        if code not in codes:
            codes.append(code)
    return codes


def normalize_recovery_code(raw: str) -> Optional[str]:
    """User input reduced to the stored form (lower case, no separators)."""
    if not isinstance(raw, str) or len(raw) > 64:
        return None
    cleaned = re.sub(r"[\s-]+", "", raw).lower()
    return cleaned if _RECOVERY_RE.fullmatch(cleaned) else None


BOOTSTRAP_SECRET_ENV = "IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET"
_CLI = "python -m ioc_enricher.web.api.security.totp"


def _grouped(secret: str) -> str:
    """*secret* in 4-character groups — easier to type into a phone."""
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def _generate() -> int:
    secret = generate_secret()
    print("1) Bu satırı sunucunun .env dosyasına ekleyin (gizli tutun; varsa eskisinin yerine):\n")
    print(f"   {BOOTSTRAP_SECRET_ENV}={secret}\n")
    print("2) Telefonunuzda bir kimlik doğrulayıcı uygulama açın (Google Authenticator,")
    print("   Microsoft Authenticator, Authy, 2FAS, Bitwarden …) ve yeni hesap ekleyin:")
    print('   "Kurulum anahtarı gir" / "Enter a setup key" seçeneğini kullanın.')
    print(f"   Hesap adı:        {ISSUER} (bootstrap admin)")
    print(f"   Kurulum anahtarı: {_grouped(secret)}")
    print(f"   Anahtar türü:     zaman tabanlı (TOTP), 6 hane, 30 saniye, SHA1")
    print("   Uygulama artık her 30 saniyede yeni bir 6 haneli kod gösterir.\n")
    print("   QR okutabilen bir araç kullanıyorsanız aynı bilgi bu URI'dedir:")
    print(f"   {otpauth_uri(secret, 'bootstrap-admin')}\n")
    print("3) Backend'i yeniden başlatın, sonra telefonu kontrol edin:")
    print(f"   {_CLI} --verify")
    print("   Girişte parolanın ardından bu uygulamadaki kodu yazın.")
    return 0


def _verify() -> int:
    """Compare the code a phone shows with the configured secret.

    Prints only whether they match — never the secret or the expected code.
    """
    # Same .env rules as the server (``IOC_ENRICHER_DOTENV`` / <cwd>/.env).
    from ....utils.config import load_env_file

    load_env_file()
    secret = os.environ.get(BOOTSTRAP_SECRET_ENV, "").strip()
    if not secret:
        print(f"{BOOTSTRAP_SECRET_ENV} tanımlı değil. Önce yeni bir anahtar üretin: {_CLI}")
        return 2
    if not is_valid_secret(secret):
        print(
            f"{BOOTSTRAP_SECRET_ENV} kullanılamıyor (base32 değil veya 128 bitten kısa); "
            f"sunucu da bu anahtarı yok sayar. Yeni bir anahtar üretin: {_CLI}"
        )
        return 2
    code = re.sub(r"\s+", "", input("Kimlik doğrulayıcı uygulamadaki 6 haneli kod: "))
    if not _CODE_RE.fullmatch(code):
        print("Kod 6 haneli bir sayı olmalı.")
        return 1
    if matching_step(secret, code) is None:
        print("Kod eşleşmedi. Olası nedenler:")
        print("  - Uygulamadaki hesap bu anahtarla eklenmemiş (anahtar değiştiyse eski kaydı silip yeniden ekleyin).")
        print("  - Telefonun saati kaymış: tarih/saat ayarında otomatik saati açın.")
        print("  - Kodun süresi doldu: uygulamadaki yeni kodla tekrar deneyin.")
        return 1
    print("Kod eşleşti: telefonunuz bu sunucunun admin girişi için hazır.")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Generate a bootstrap-admin secret (default) or ``--verify`` a phone."""
    parser = argparse.ArgumentParser(
        prog=_CLI,
        description="Bootstrap admin için TOTP anahtarı üretir veya telefondaki kodu doğrular.",
    )
    parser.add_argument(
        "--verify", action="store_true",
        help=f".env'deki {BOOTSTRAP_SECRET_ENV} ile telefondaki kodu karşılaştırır.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    return _verify() if args.verify else _generate()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main(sys.argv[1:]))
