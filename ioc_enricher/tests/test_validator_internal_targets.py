"""
Internal network indicators never reach third-party providers.

An address or host name that only means something inside the operator's own
network (RFC 1918, loopback, link-local, CGNAT, multicast, reserved, ULA,
special-use names such as ``.local``) would leak the internal topology to
every provider queried, and spends quota on lookups that cannot succeed.
``IOCValidator.validate`` rejects them for every IOC type that carries a host
(IP, URL, domain, e-mail). Type *detection* is unchanged.

Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32) stay allowed: they are routable-shaped examples used across
the docs and tests and reveal nothing about a real network.
"""
from __future__ import annotations

import pytest

from ioc_enricher.core.validator import IOCValidator
from ioc_enricher.models.ioc import IOCType

_INTERNAL = [
    "10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.1", "192.168.1.1",
    "127.0.0.1", "127.8.8.8", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "224.0.0.251", "239.255.255.250", "240.0.0.1", "255.255.255.255",
    "192.0.0.8", "198.18.0.1",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
    "::ffff:192.168.1.1", "::ffff:10.0.0.1",
]


@pytest.mark.parametrize("value", _INTERNAL)
def test_internal_ip_is_rejected(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert ioc is None
    assert error and "internal" in error.lower()


@pytest.mark.parametrize("value", [
    "http://192.168.1.10/admin",
    "https://10.0.0.5:8443/login",
    "http://127.0.0.1/",
    "http://[fe80::1]/",
    "http://[::1]:8080/x",
    "http://fileserver.local/share",
    "https://intranet.corp.internal/",
    "http://printer.home.arpa/",
    "http://app.localhost/",
])
def test_internal_url_is_rejected(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert ioc is None
    assert error and "internal" in error.lower()


@pytest.mark.parametrize("value", [
    "nas.local", "build.internal", "router.home.arpa", "api.localhost",
])
def test_internal_domain_is_rejected(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert ioc is None
    assert error and "internal" in error.lower()


@pytest.mark.parametrize("value", ["admin@mail.internal", "ops@nas.local"])
def test_internal_email_domain_is_rejected(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert ioc is None
    assert error and "internal" in error.lower()


# Never delegated in public DNS, but common on private networks.
_PRIVATE_SUFFIXES = ["localdomain", "lan", "home", "corp", "intranet", "private"]


@pytest.mark.parametrize("suffix", _PRIVATE_SUFFIXES)
@pytest.mark.parametrize("shape", [
    "srv01.{}", "a.b.{}", "SRV01.{}", "http://srv01.{}/login", "https://srv01.{}.:8443/", "ops@srv01.{}",
])
def test_private_network_suffix_is_rejected(shape: str, suffix: str) -> None:
    ioc, error = IOCValidator.validate(shape.format(suffix))
    assert ioc is None
    assert error and "internal" in error.lower()


@pytest.mark.parametrize("suffix", _PRIVATE_SUFFIXES)
@pytest.mark.parametrize("shape", ["{}.example.com", "{}.com", "my{}.net", "http://{}.example.com/x"])
def test_private_suffix_counts_only_as_the_last_label(shape: str, suffix: str) -> None:
    ioc, error = IOCValidator.validate(shape.format(suffix))
    assert error is None and ioc is not None


def test_rejection_does_not_echo_the_value() -> None:
    _, error = IOCValidator.validate("10.20.30.40")
    assert "10.20.30.40" not in error


@pytest.mark.parametrize("value,expected", [
    ("8.8.8.8", IOCType.IPV4),
    ("1.1.1.1", IOCType.IPV4),
    ("203.0.113.7", IOCType.IPV4),
    ("198.51.100.23", IOCType.IPV4),
    ("192.0.2.1", IOCType.IPV4),
    ("172.32.0.1", IOCType.IPV4),     # just outside 172.16.0.0/12
    ("100.128.0.1", IOCType.IPV4),    # just outside 100.64.0.0/10
    ("2001:4860:4860::8888", IOCType.IPV6),
    ("2001:db8::1", IOCType.IPV6),
    ("http://203.0.113.7/payload", IOCType.URL),
    ("https://example.com/path", IOCType.URL),
    ("evil.example.com", IOCType.DOMAIN),
    ("localdomain.com", IOCType.DOMAIN),  # ".local" only as a whole label
    ("user@example.com", IOCType.EMAIL),
])
def test_public_and_documentation_values_still_validate(value: str, expected: IOCType) -> None:
    ioc, error = IOCValidator.validate(value)
    assert error is None
    assert ioc is not None and ioc.ioc_type == expected


def test_detection_is_unchanged_for_internal_values() -> None:
    assert IOCValidator.identify("192.168.0.1") == IOCType.IPV4
    assert IOCValidator.identify("::1") == IOCType.IPV6


@pytest.mark.parametrize("value", [
    "http://0x7f000001/",          # hex integer
    "http://0177.0.0.1/",          # octal parts
    "http://127.1/",               # short form
    "http://0x7f.1/",              # hex + short
    "http://10.0x1.1/",            # mixed
    "http://0300.0250.0001.0001/",  # octal 192.168.1.1
])
def test_non_standard_ipv4_url_hosts_are_internal(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert ioc is None and "internal" in error.lower()


@pytest.mark.parametrize("value", [
    "64:ff9b::7f00:1",     # NAT64 of 127.0.0.1
    "64:ff9b::a00:1",      # NAT64 of 10.0.0.1
    "2002:7f00:1::1",      # 6to4 of 127.0.0.1
    "2002:c0a8:101::1",    # 6to4 of 192.168.1.1
    "http://[64:ff9b::a00:1]/",
])
def test_ipv4_embedded_in_ipv6_is_checked(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert ioc is None and "internal" in error.lower()


@pytest.mark.parametrize("value", [
    "64:ff9b::808:808",        # NAT64 of 8.8.8.8
    "2002:808:808::1",         # 6to4 of 8.8.8.8
    "http://0x08080808/",      # 8.8.8.8 in hex
    "http://123abc.example.com/",
])
def test_embedded_public_addresses_still_validate(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert error is None and ioc is not None


@pytest.mark.parametrize("value", [
    "http://127.0.0.1./",             # trailing dot on an IP host
    "http://10.0.0.1../admin",        # several trailing dots
    "http://nas.local./",             # trailing dot on a special-use name
    "http://127.0.0.1\@example.com/",  # WHATWG: "\" ends the authority
    "http://example.com\@10.0.0.1/",   # either reading is checked
    "::7f00:1",                       # IPv4-compatible IPv6 (::/96)
    "http://[::a00:1]/",
])
def test_parser_differentials_do_not_bypass_the_filter(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert ioc is None and "internal" in error.lower()


@pytest.mark.parametrize("value", [
    "http://user@example.com/login",   # userinfo is a legitimate IOC shape
    "http://example.com./",
    "::808:808",                       # IPv4-compatible form of 8.8.8.8
])
def test_parser_differential_fixes_keep_public_values(value: str) -> None:
    ioc, error = IOCValidator.validate(value)
    assert error is None and ioc is not None
