"""
IOC validation and sanitisation.

All user input passes through this module before reaching any provider.
Invalid or unrecognised indicators are rejected early with a clear reason.

Usage:
    from ioc_enricher.core.validator import IOCValidator, sanitize_ioc

    clean = sanitize_ioc("hxxp://evil[.]com")   # → "http://evil.com"
    ioc, error = IOCValidator.validate(clean)    # returns IOC or raises
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from ..models.ioc import IOC, IOCType


# ---------------------------------------------------------------------------
# Compiled regex patterns
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)"
    r"+[a-zA-Z]{2,}$"
)
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_EMAIL_RE = re.compile(
    r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
)
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

# Maximum lengths for basic sanity
_MAX_IOC_LEN = 2048
_MAX_DOMAIN_LEN = 253

# Control (C0/C1, incl. ESC and tab), invisible formatting (bidi overrides,
# zero-width, BOM), surrogates and line/paragraph separators. No IOC type
# legitimately contains them; in a URL they could rewrite a terminal or make
# the indicator read differently from what is sent to the providers.
_INVISIBLE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _has_invisible_characters(value: str) -> bool:
    if value.isprintable():
        return False
    return any(unicodedata.category(ch) in _INVISIBLE_CATEGORIES for ch in value)


class IOCValidator:
    """
    Stateless validator that identifies and validates IOC strings.

    Detection order matters:
        1. IP address (v4 then v6)
        2. Hash (MD5 → SHA1 → SHA256)
        3. URL (before domain, since URLs contain domains)
        4. Email (before domain for the same reason)
        5. Domain
        6. Unknown → rejected
    """

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @classmethod
    def validate(cls, raw: str) -> Tuple[Optional[IOC], Optional[str]]:
        """
        Validate and classify *raw* as an IOC.

        Args:
            raw: The indicator string (should already be sanitised).

        Returns:
            A ``(IOC, None)`` tuple on success, or ``(None, error_message)``
            on failure.
        """
        if not raw or not raw.strip():
            return None, "IOC value cannot be empty."

        value = raw.strip()

        if len(value) > _MAX_IOC_LEN:
            return None, f"IOC exceeds maximum length ({_MAX_IOC_LEN} chars)."

        # The value is not echoed: it is what makes the message unsafe.
        if _has_invisible_characters(value):
            return None, "IOC contains control or invisible formatting characters."

        ioc_type = cls._detect_type(value)
        if ioc_type == IOCType.UNKNOWN:
            return None, (
                f"'{value[:80]}' does not match any supported IOC type "
                f"(IPv4, IPv6, domain, URL, hash, email)."
            )

        # Not echoed either: an internal address is exactly what must not
        # travel further (logs, provider requests).
        if _is_internal_target(value, ioc_type):
            return None, (
                "IOC points to an internal or reserved network address/name; "
                "it is not sent to external threat-intelligence providers."
            )

        return IOC(value=value, ioc_type=ioc_type), None

    @classmethod
    def identify(cls, raw: str) -> IOCType:
        """Detect the IOC type without full validation (convenience method)."""
        return cls._detect_type(raw.strip()) if raw else IOCType.UNKNOWN

    # ------------------------------------------------------------------
    # Individual type checkers (public for use in tests)
    # ------------------------------------------------------------------

    @staticmethod
    def is_ipv4(value: str) -> bool:
        try:
            ipaddress.IPv4Address(value)
            return True
        except ValueError:
            return False

    @staticmethod
    def is_ipv6(value: str) -> bool:
        try:
            ipaddress.IPv6Address(value)
            return True
        except ValueError:
            return False

    @staticmethod
    def is_md5(value: str) -> bool:
        return bool(_MD5_RE.fullmatch(value))

    @staticmethod
    def is_sha1(value: str) -> bool:
        return bool(_SHA1_RE.fullmatch(value))

    @staticmethod
    def is_sha256(value: str) -> bool:
        return bool(_SHA256_RE.fullmatch(value))

    @staticmethod
    def is_url(value: str) -> bool:
        return bool(_URL_RE.match(value))

    @staticmethod
    def is_email(value: str) -> bool:
        return bool(_EMAIL_RE.fullmatch(value))

    @staticmethod
    def is_domain(value: str) -> bool:
        if not value or len(value) > _MAX_DOMAIN_LEN:
            return False
        return bool(_DOMAIN_RE.fullmatch(value))

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @classmethod
    def _detect_type(cls, value: str) -> IOCType:
        if cls.is_ipv4(value):
            return IOCType.IPV4
        if cls.is_ipv6(value):
            return IOCType.IPV6
        if cls.is_md5(value):
            return IOCType.MD5
        if cls.is_sha1(value):
            return IOCType.SHA1
        if cls.is_sha256(value):
            return IOCType.SHA256
        if cls.is_url(value):
            return IOCType.URL
        if cls.is_email(value):
            return IOCType.EMAIL
        if cls.is_domain(value):
            return IOCType.DOMAIN
        return IOCType.UNKNOWN


# ---------------------------------------------------------------------------
# Internal targets (never sent to third-party providers)
# ---------------------------------------------------------------------------

# Networks that only mean something inside a private network, or are not
# unicast destinations at all. Spelled out instead of ``is_private`` /
# ``is_global`` on purpose: those also cover the documentation ranges
# (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), which
# reveal nothing about a real network and stay usable as examples.
_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",          # "this" network
    "10.0.0.0/8",         # RFC 1918
    "100.64.0.0/10",      # carrier-grade NAT (RFC 6598)
    "127.0.0.0/8",        # loopback
    "169.254.0.0/16",     # link-local (incl. cloud metadata)
    "172.16.0.0/12",      # RFC 1918
    "192.0.0.0/24",       # IETF protocol assignments
    "192.168.0.0/16",     # RFC 1918
    "198.18.0.0/15",      # benchmarking
    "224.0.0.0/4",        # multicast
    "240.0.0.0/4",        # reserved, incl. broadcast
    "::/128",             # unspecified
    "::1/128",            # loopback
    "fc00::/7",           # unique local
    "fe80::/10",          # link-local
    "ff00::/8",           # multicast
))
# Special-use names (RFC 6761/6762/8375), the ICANN-reserved ".internal" and
# suffixes private networks use that do not exist in public DNS.
_INTERNAL_SUFFIXES = (
    "localhost", "local", "internal", "home.arpa",
    "localdomain", "lan", "home", "corp", "intranet", "private",
)


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> Optional[ipaddress.IPv4Address]:
    """The IPv4 address an IPv6 address carries (mapped, 6to4, NAT64)."""
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    # Deprecated IPv4-compatible form ::a.b.c.d (::/96, apart from :: and ::1).
    if int(ip) >> 32 == 0 and int(ip) > 1:
        return ipaddress.IPv4Address(int(ip))
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def _is_internal_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(ip)
        if embedded is not None:
            ip = embedded
    return any(ip in net for net in _INTERNAL_NETWORKS if net.version == ip.version)


_LOOSE_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$", re.IGNORECASE)


def _loose_ipv4(host: str) -> Optional[str]:
    """
    The dotted-quad form of a host written the way inet_aton accepts it
    (``0x7f000001``, ``0177.0.0.1``, ``127.1``, ``0x7f.1``) — browsers and
    HTTP clients resolve these to an IPv4 address — or ``None``.
    """
    if not _LOOSE_IPV4_RE.fullmatch(host):
        return None
    try:
        parts = [
            int(p, 16) if p.lower().startswith("0x")
            else int(p, 8) if len(p) > 1 and p.startswith("0")
            else int(p)
            for p in host.split(".")
        ]
    except ValueError:  # e.g. an "8" or "9" in an octal part
        return None
    # The last part fills every remaining byte (inet_aton semantics).
    *head, last = parts
    if any(p > 0xFF for p in head) or last >= 1 << (8 * (4 - len(head))):
        return None
    value = 0
    for p in head:
        value = (value << 8) | p
    value = (value << (8 * (4 - len(head)))) | last
    return str(ipaddress.IPv4Address(value))


def _is_internal_name(host: str) -> bool:
    name = host.rstrip(".").lower()
    return any(name == s or name.endswith("." + s) for s in _INTERNAL_SUFFIXES)


def _normal_host(host: Optional[str]) -> Optional[str]:
    if not host:
        return None
    # A trailing dot is the same host ("127.0.0.1." is 127.0.0.1).
    host = host.rstrip(".")
    if not host:
        return None
    # http://2130706433/, http://0x7f000001/, http://127.1/ … are all
    # 127.0.0.1 to a client; check the address they resolve to.
    return _loose_ipv4(host) or host


def _url_hosts(value: str) -> List[str]:
    r"""
    Every host a client could take *value* to name. urllib (RFC 3986) keeps a
    backslash inside the authority while browsers (WHATWG) treat it as "/",
    so ``http://127.0.0.1\@example.com/`` is example.com to one and
    127.0.0.1 to the other: both readings are checked.
    """
    hosts: List[str] = []
    for candidate in (value, value.replace("\\", "/")):
        try:
            host = _normal_host(urlsplit(candidate).hostname)
        except ValueError:
            continue
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _is_internal_target(value: str, ioc_type: IOCType) -> bool:
    """True when *value* names an address or host of an internal network."""
    if ioc_type in (IOCType.IPV4, IOCType.IPV6):
        return _is_internal_ip(value)
    if ioc_type == IOCType.URL:
        return any(_is_internal_ip(h) or _is_internal_name(h) for h in _url_hosts(value))
    if ioc_type == IOCType.DOMAIN:
        return _is_internal_name(value)
    if ioc_type == IOCType.EMAIL:
        return _is_internal_name(value.rsplit("@", 1)[-1])
    return False


# ---------------------------------------------------------------------------
# Sanitisation helper
# ---------------------------------------------------------------------------

# Matched in any letter case: reports write hXXp://, HXXPS://, [DOT], (At).
_DEFANG_PATTERNS = [
    (re.compile(r"hxxps://", re.IGNORECASE), "https://"),
    (re.compile(r"hxxp://", re.IGNORECASE), "http://"),
    (re.compile(r"\[\.\]|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[@\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
]


def sanitize_ioc(raw: str) -> str:
    """
    Refang a potentially defanged indicator.

    Common defanging patterns found in threat reports (any letter case):
        hxxp://evil[.]com  →  http://evil.com
        HXXPS://evil[DOT]com  →  https://evil.com
        192[.]168[.]1[.]1  →  192.168.1.1
        user[@]evil[.]com  →  user@evil.com

    Args:
        raw: Raw indicator string from user input or a text file.

    Returns:
        Sanitised string ready for validation.
    """
    value = raw.strip()
    for pattern, normal in _DEFANG_PATTERNS:
        value = pattern.sub(normal, value)
    return value
