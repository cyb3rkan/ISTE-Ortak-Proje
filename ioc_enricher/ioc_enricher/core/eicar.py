"""
Known anti-malware test files (EICAR).

These hashes are the canonical detection-validation samples — they are SAFE
by design and are not real malware. Many AV/EDR engines flag them with very
high detection counts (e.g. 60+/75 on VirusTotal), which would otherwise
trigger CRITICAL risk assessments and panic-style remediation advice.

This module gives the scoring and AI layers a way to tag these IOCs so they
can be interpreted as "detection validation samples" rather than active
threats, without weakening the response to genuine high-confidence threats.

Only well-known, public, harmless test families belong here. Adding entries
to this registry must NOT be a way to suppress true positives.
"""
from __future__ import annotations

from typing import Optional

# Canonical EICAR anti-malware test file hashes.
# Source: https://en.wikipedia.org/wiki/EICAR_test_file
_EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"
_EICAR_SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
_EICAR_SHA256 = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
)

_KNOWN_TEST_HASHES: dict[str, str] = {
    _EICAR_MD5: "EICAR",
    _EICAR_SHA1: "EICAR",
    _EICAR_SHA256: "EICAR",
}


def known_test_file_family(value: Optional[str]) -> Optional[str]:
    """
    Return the test-file family name when *value* matches a known sample.

    Matching is case-insensitive and whitespace-tolerant. Returns ``None``
    for anything that is not a known test file — including all unknown
    hashes, IPs, domains, URLs and emails.
    """
    if not value or not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    return _KNOWN_TEST_HASHES.get(normalized)


def is_known_test_file(value: Optional[str]) -> bool:
    """True iff *value* is a known anti-malware test-file hash."""
    return known_test_file_family(value) is not None
