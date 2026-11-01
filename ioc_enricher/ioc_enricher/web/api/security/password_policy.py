"""
Common-password check for account passwords (offline, no extra dependency).

Length alone (12+) does not stop the passwords attackers try first:
``Password1234!``, ``123456789012``, ``qwertyuiop12``, ``aaaaaaaaaaaa``.
:func:`common_password_problem` rejects

* values on a small bundled list of breached/common long passwords,
* a common base word dressed up only with digits and symbols
  (``Parola2024!!``, ``Qwerty123456``),
* keyboard / alphabet / digit runs and their wrap-arounds
  (``1234567890123``, ``abcdefghijklm``, ``qwertyuiopas``),
* values with fewer than :data:`MIN_DISTINCT_CHARS` different characters
  (``abababababab``).

No network call is made (no breach API): passwords never leave the server.
Nothing here logs or returns the password.
"""
from __future__ import annotations

import re
from typing import Optional

#: Fewest different characters an account password must contain.
MIN_DISTINCT_CHARS = 5

# Long entries from public breach top lists (lower-cased). Short ones are
# already refused by the 12-character minimum.
_COMMON_PASSWORDS = frozenset({
    "123456789012", "1234567890123", "12345678901234", "123456789123",
    "123123123123", "111111111111", "000000000000", "121212121212",
    "123456123456", "123321123321", "098765432109", "147258369147",
    "1q2w3e4r5t6y", "1q2w3e4r5t6y7u", "q1w2e3r4t5y6", "1qaz2wsx3edc",
    "zaq12wsxcde3", "qazwsxedcrfv", "qwertyuiop12", "qwertyuiop123",
    "qwertyuiopasdf", "asdfghjkl123", "zxcvbnm12345", "qwerty123456",
    "password1234", "password12345", "password123456", "passwordpassword",
    "p@ssw0rd1234", "passw0rd1234", "iloveyou1234", "iloveyouiloveyou",
    "letmein12345", "welcome12345", "welcome123456", "administrator",
    "administrator1", "adminadmin123", "abc123abc123", "abcd1234abcd",
    "football1234", "baseball1234", "superman1234", "trustno1trustno1",
    "sunshine1234", "princess1234", "starwars1234", "michael12345",
    "parola123456", "sifre1234567", "şifre1234567", "galatasaray1905",
    "fenerbahce1907", "besiktas1903", "trabzonspor1967", "turkiye123456",
    "istanbul1234", "ankara123456", "123456789asd", "123456789qwe",
})

# A common word that, with only digits/symbols around it, is still common.
_BASE_WORDS = frozenset({
    "password", "passw", "pass", "parola", "sifre", "şifre", "qwerty", "qwertyuiop",
    "asdf", "asdfgh", "asdfghjkl", "zxcvbnm", "admin", "administrator", "root",
    "welcome", "iloveyou", "letmein", "monkey", "dragon", "master", "login",
    "football", "baseball", "superman", "batman", "sunshine", "princess",
    "starwars", "trustno", "changeme", "default", "secret", "guest", "test",
    "galatasaray", "fenerbahce", "besiktas", "trabzonspor", "turkiye", "istanbul",
    "ankara", "ioc", "iocenricher", "enricher",
})

# Character runs people type as "random": digits, alphabet, keyboard rows.
_RUNS = (
    "01234567890",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "qwertyuiopasdfghjklzxcvbnm",  # row after row
    "qwertzuiop", "yxcvbnm",  # QWERTZ
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_NON_LETTERS = re.compile(r"[^a-zçğıöşü]+")
# Digits and ASCII symbols people put before/after a word.
_DECORATION = "0123456789!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ "


def _is_run(value: str) -> bool:
    """The whole value walks one run forwards or backwards (wrapping)."""
    if len(value) < 4:
        return False
    for run in _RUNS:
        for seq in (run, run[::-1]):
            doubled = seq * (len(value) // len(seq) + 2)
            if value in doubled:
                return True
    return False


def common_password_problem(password: str) -> Optional[str]:
    """
    A Turkish reason why *password* is too common, or ``None`` when it passes.

    Only the bundled lists and simple patterns are checked; length and
    identity rules are enforced by the caller.
    """
    lowered = password.casefold().strip()
    if len(set(lowered)) < MIN_DISTINCT_CHARS:
        return "parola çok az farklı karakter içeriyor"
    if lowered in _COMMON_PASSWORDS or lowered.translate(_LEET) in _COMMON_PASSWORDS:
        return "bu parola sızdırılmış parola listelerinde yaygın olarak geçiyor"
    if _is_run(lowered):
        return "parola ardışık karakterlerden oluşuyor (ör. 1234…, abcd…, qwerty…)"
    # The word part: digits/symbols around it removed, leetspeak inside it
    # undone ("P@ssw0rd1234!" -> "password").
    core = _NON_LETTERS.sub("", lowered.strip(_DECORATION).translate(_LEET))
    if not core:
        return "parola yalnızca rakam ve sembollerden oluşuyor"
    if core in _BASE_WORDS or _is_run(core):
        return "parola yaygın bir kelime ve rakam/sembol kalıbından oluşuyor"
    return None
