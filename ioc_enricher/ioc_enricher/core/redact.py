"""
Redaction of URL indicators before they leave the process.

A URL indicator may carry secrets that belong to a victim or to the analyst:
credentials in the authority (``https://user:pass@host/``), a password-reset
or session token, a signed-download signature. Those are not threat
intelligence — the host, path and harmless parameters are — so external
services (threat-intel providers, the AI model) only ever receive
:func:`redact_url` of the indicator.

Rules:

* The userinfo part of the authority (everything up to the last ``@``) is
  dropped.
* In the query and in a ``key=value``-shaped fragment, the value of every
  parameter whose name looks secret (see :func:`_is_secret_name`) becomes
  :data:`REDACTED`. Empty values stay empty.
* Everything else is kept byte for byte — no re-encoding, no reordering — so
  a URL without secrets is sent exactly as before.

Trade-off: a provider keyed on the exact URL (VirusTotal's URL id, OTX's
indicator path) is now asked about the redacted URL. A secret-bearing URL is
usually unique to one victim, so its exact form is rarely known to a provider
anyway; host, path and the remaining parameters still identify the campaign.
The indicator itself is kept as entered in the local result and report.
"""
from __future__ import annotations

import re
import urllib.parse

__all__ = ["REDACTED", "redact_url"]

#: Replacement for a masked parameter value (URL-safe, no encoding needed).
REDACTED = "REDACTED"

# scheme "://" authority rest — the authority ends at the first "/", "?", "#"
# or "\" (browsers treat a backslash as a path separator).
_URL_PARTS = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*://)([^/?#\\]*)(.*)$", re.DOTALL)

# Name parts (split on anything but letters and digits) that mark a secret.
_SECRET_PARTS = frozenset({
    "token", "key", "apikey", "sig", "signature", "code", "otp",
    "password", "passwd", "pwd", "pass", "secret", "session", "sessionid",
    "sid", "auth", "authorization", "jwt", "credential", "credentials",
})
# Substrings of the compacted name ("AccessToken" -> "accesstoken") that mark
# a secret even without a separator.
_SECRET_SUBSTRINGS = ("token", "secret", "password", "passwd", "signature",
                      "apikey", "session", "sessid", "credential")


def _is_secret_name(raw_name: str) -> bool:
    name = urllib.parse.unquote_plus(raw_name).lower()
    parts = [p for p in re.split(r"[^a-z0-9]+", name) if p]
    if any(p in _SECRET_PARTS for p in parts):
        return True
    compact = "".join(parts)
    return any(s in compact for s in _SECRET_SUBSTRINGS)


def _redact_params(text: str) -> str:
    """Mask secret values in an ``a=1&b=2`` string, keeping everything else."""
    out = []
    for pair in text.split("&"):
        name, sep, value = pair.partition("=")
        if sep and value and _is_secret_name(name):
            pair = f"{name}={REDACTED}"
        out.append(pair)
    return "&".join(out)


def redact_url(url: str) -> str:
    """*url* without userinfo and with secret-shaped parameter values masked."""
    if not isinstance(url, str):
        raise TypeError("url must be a string")
    match = _URL_PARTS.match(url)
    if match is None:
        return url
    scheme, authority, rest = match.groups()
    host = authority.rpartition("@")[2]

    before_fragment, hash_sep, fragment = rest.partition("#")
    path, query_sep, query = before_fragment.partition("?")
    if query_sep:
        query = _redact_params(query)
    if hash_sep and "=" in fragment:
        fragment = _redact_params(fragment)
    return f"{scheme}{host}{path}{query_sep}{query}{hash_sep}{fragment}"
