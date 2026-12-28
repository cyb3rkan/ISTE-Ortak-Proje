"""
Provider detail for the SOC analyst report (``data_summary``).

The analyst and admin views carry more provider context than the plain
report. The same allow-list still bounds it:

* only named fields leave the process; for lists of records only the named
  keys of each record do — AbuseIPDB report comments and Shodan service
  banners (provider free text) never do;
* lists are capped and their items must be plain values, so a tampered
  stored report cannot smuggle nested data through a record;
* a field the provider data does not carry stays absent;
* the everyday view drops every one of the new fields.
"""
from __future__ import annotations

import json

import pytest

from ioc_enricher.web.audience import EVERYDAY_SUMMARY_KEYS, shape_for_audience
from ioc_enricher.web.mappers import safe_provider_summary
from ioc_enricher.web.schemas import EnrichmentDTO, ProviderResultDTO, RiskDTO

_COMMENT = "PRIVATE-COMMENT reporter wrote this"
_BANNER = "BANNER-TEXT SSH-2.0-OpenSSH_8.9"

_VT = {
    "malicious_count": 3, "total_engines": 70,
    "registrar": "Example Registrar", "file_type": "Win32 EXE", "file_size": 4096,
    "md5": "d" * 32, "sha1": "e" * 40, "sha256": "f" * 64,
}

_ABUSE = {
    "abuse_confidence_score": 90, "total_reports": 12,
    "is_tor": True, "country_name": "Netherlands",
    "hostnames": ["host.example.net"],
    "recent_reports": [
        {"reported_at": f"2026-11-0{i}T10:00:00+00:00", "comment": _COMMENT,
         "categories": [18, 22], "reporter_country": "DE"}
        for i in range(1, 8)
    ],
}

_SHODAN = {
    "ports": [22, 80], "city": "Amsterdam", "domains": ["example.net"],
    "services": [
        {"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "8.9",
         "banner": _BANNER},
        {"port": 80, "transport": "tcp", "product": None, "version": None, "banner": ""},
    ],
    "vulns": [f"CVE-2026-{n:04d}" for n in range(25)],
}

_OTX = {
    "pulse_count": 4, "country_name": "Netherlands",
    "pulse_references": [{"name": f"Campaign {i}", "author": "analyst"} for i in range(7)],
    "tags": [f"tag{i}" for i in range(20)],
    "malware_families": ["Cobalt Strike"],
    "industries": ["Finance"],
}

_CROWDSEC = {
    "reputation": "malicious", "confidence": "high", "background_noise": "low",
    "background_noise_score": 2, "scores_overall": {"threat": 4, "total": 3},
    "behaviors": [{"name": "http:scan", "label": "HTTP Scan"}], "false_positives": [],
    "classifications": [{"name": "proxy:vpn", "label": "VPN"}], "proxy_or_vpn": True,
    "first_seen": "2026-09-01T00:00:00+00:00", "last_seen": "2026-12-20T00:00:00+00:00",
    "as_name": "Example Hosting", "as_num": 64500, "country": "NL",
}

#: The fields this change adds, per provider.
_NEW_KEYS = {
    "VirusTotal": {"registrar", "file_type", "file_size", "md5", "sha1", "sha256"},
    "AbuseIPDB": {"is_tor", "country_name", "hostnames", "recent_reports"},
    "Shodan": {"services", "vulns", "city", "domains"},
    "AlienVault OTX": {"pulse_references", "country_name"},
    "CrowdSec": set(_CROWDSEC),
}

_DATA = {
    "VirusTotal": _VT, "AbuseIPDB": _ABUSE, "Shodan": _SHODAN,
    "AlienVault OTX": _OTX, "CrowdSec": _CROWDSEC,
}


# --- the allow-list carries the new fields ---------------------------------------

@pytest.mark.parametrize("provider", sorted(_NEW_KEYS))
def test_new_fields_reach_the_summary(provider: str) -> None:
    out = safe_provider_summary(provider, _DATA[provider])
    assert _NEW_KEYS[provider] <= set(out)


def test_virustotal_file_and_registrar_values() -> None:
    out = safe_provider_summary("VirusTotal", _VT)
    assert out["registrar"] == "Example Registrar"
    assert (out["file_type"], out["file_size"]) == ("Win32 EXE", 4096)
    assert (out["md5"], out["sha1"], out["sha256"]) == ("d" * 32, "e" * 40, "f" * 64)


def test_crowdsec_values() -> None:
    out = safe_provider_summary("CrowdSec", _CROWDSEC)
    assert {k: out[k] for k in _NEW_KEYS["CrowdSec"]} == {
        k: _CROWDSEC[k] for k in _NEW_KEYS["CrowdSec"]
    }


@pytest.mark.parametrize("provider", sorted(_NEW_KEYS))
def test_fields_the_data_does_not_carry_stay_absent(provider: str) -> None:
    out = safe_provider_summary(provider, {"unrelated": 1})
    assert not (_NEW_KEYS[provider] & set(out))


# --- AbuseIPDB reports: no comments --------------------------------------------

def test_abuse_reports_keep_only_date_categories_and_country() -> None:
    reports = safe_provider_summary("AbuseIPDB", _ABUSE)["recent_reports"]
    assert reports[0] == {
        "reported_at": "2026-11-01T10:00:00+00:00",
        "categories": [18, 22],
        "reporter_country": "DE",
    }
    assert all(set(r) == {"reported_at", "categories", "reporter_country"} for r in reports)


def test_abuse_report_comment_never_leaves() -> None:
    out = safe_provider_summary("AbuseIPDB", _ABUSE)
    assert "PRIVATE-COMMENT" not in json.dumps(out)


def test_abuse_reports_are_capped_at_five() -> None:
    assert len(safe_provider_summary("AbuseIPDB", _ABUSE)["recent_reports"]) == 5


def test_abuse_report_items_that_are_not_records_are_dropped() -> None:
    out = safe_provider_summary("AbuseIPDB", {"recent_reports": [_COMMENT, 7, None]})
    assert out["recent_reports"] == []


def test_record_fields_that_are_not_lists_are_dropped() -> None:
    out = safe_provider_summary("AbuseIPDB", {"recent_reports": {"comment": _COMMENT}})
    assert "recent_reports" not in out


def test_nested_data_inside_a_record_is_dropped() -> None:
    # A tampered stored report must not smuggle free text through a record.
    tampered = {"recent_reports": [{
        "reported_at": {"comment": _COMMENT},
        "categories": [18, {"comment": _COMMENT}],
        "reporter_country": "DE",
    }]}
    out = safe_provider_summary("AbuseIPDB", tampered)
    assert out["recent_reports"] == [{"categories": [18], "reporter_country": "DE"}]


def test_secret_shaped_text_inside_a_record_is_scrubbed() -> None:
    out = safe_provider_summary("Shodan", {"services": [
        {"port": 22, "product": "api_key=SECRET1234567890ABCDEF"},
    ]})
    assert "SECRET1234567890ABCDEF" not in json.dumps(out)


# --- Shodan services and CVEs: no banners ----------------------------------------

def test_shodan_services_keep_only_port_transport_product_version() -> None:
    services = safe_provider_summary("Shodan", _SHODAN)["services"]
    assert services == [
        {"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "8.9"},
        {"port": 80, "transport": "tcp", "product": None, "version": None},
    ]
    assert "BANNER-TEXT" not in json.dumps(safe_provider_summary("Shodan", _SHODAN))


def test_shodan_services_are_capped() -> None:
    many = {"services": [{"port": p, "transport": "tcp"} for p in range(1, 60)]}
    assert len(safe_provider_summary("Shodan", many)["services"]) == 20


def test_shodan_vulns_are_capped_and_the_count_stays_whole() -> None:
    out = safe_provider_summary("Shodan", _SHODAN)
    assert out["vulns"] == [f"CVE-2026-{n:04d}" for n in range(20)]
    assert out["vulns_count"] == 25


def test_shodan_vulns_keep_only_plain_ids() -> None:
    out = safe_provider_summary("Shodan", {"vulns": ["CVE-2026-0001", {"x": 1}, ["y"]]})
    assert out["vulns"] == ["CVE-2026-0001"]


# --- OTX -------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["AlienVault OTX", "OTX"])
def test_otx_pulse_references_keep_name_and_author_capped(name: str) -> None:
    data = dict(_OTX, pulse_references=[
        {"name": f"Campaign {i}", "author": "analyst", "description": "free text"}
        for i in range(7)
    ])
    refs = safe_provider_summary(name, data)["pulse_references"]
    assert refs == [{"name": f"Campaign {i}", "author": "analyst"} for i in range(5)]


@pytest.mark.parametrize("name", ["AlienVault OTX", "OTX"])
def test_otx_context_lists_are_capped(name: str) -> None:
    out = safe_provider_summary(name, _OTX)
    assert out["tags"] == [f"tag{i}" for i in range(15)]
    assert out["malware_families"] == ["Cobalt Strike"]
    assert out["industries"] == ["Finance"]
    assert out["country_name"] == "Netherlands"


# --- stored reports are re-filtered with the same function -----------------------

@pytest.mark.parametrize("provider", sorted(_NEW_KEYS))
def test_filtering_twice_changes_nothing(provider: str) -> None:
    once = safe_provider_summary(provider, _DATA[provider])
    assert safe_provider_summary(provider, once) == once


# --- the everyday view stays as it was -------------------------------------------

def _dto() -> EnrichmentDTO:
    return EnrichmentDTO(
        ioc="203.0.113.7", ioc_type="ipv4",
        risk=RiskDTO(score=72, level="HIGH"),
        providers=[
            ProviderResultDTO(name=name, status="success",
                              data_summary=safe_provider_summary(name, data))
            for name, data in _DATA.items()
        ],
    )


def test_no_new_field_is_an_everyday_field() -> None:
    # OTX ``tags`` / ``industries`` / ``malware_families`` were allow-listed
    # but never produced; all three are SOC detail, not plain-report facts.
    new = set().union(*_NEW_KEYS.values()) | {"tags", "industries", "malware_families"}
    # CrowdSec is new as a whole; its plain-report fields are checked below.
    new -= {"last_seen"}
    assert not new & EVERYDAY_SUMMARY_KEYS


def test_everyday_view_drops_the_new_fields() -> None:
    shaped = shape_for_audience(_dto(), "everyday")
    for provider in shaped.providers:
        if provider.name == "CrowdSec":
            assert set(provider.data_summary) == {
                "reputation", "background_noise", "false_positives", "last_seen"}
            continue
        assert set(provider.data_summary) <= EVERYDAY_SUMMARY_KEYS, provider.name
        assert not (_NEW_KEYS[provider.name] & set(provider.data_summary)), provider.name
    dumped = json.dumps(shaped.model_dump(mode="json"))
    for marker in ("Example Registrar", "OpenSSH", "CVE-2026-", "Campaign 0", "Netherlands"):
        assert marker not in dumped, marker


@pytest.mark.parametrize("audience", ["analyst", "admin"])
def test_analyst_and_admin_views_keep_the_new_fields(audience: str) -> None:
    shaped = shape_for_audience(_dto(), audience)
    for provider in shaped.providers:
        assert _NEW_KEYS[provider.name] <= set(provider.data_summary), provider.name
