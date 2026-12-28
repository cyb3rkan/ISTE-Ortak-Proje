"""
Tests for ProviderAggregator and MITREMapper.
"""
import pytest
from unittest.mock import MagicMock

from ioc_enricher.core.aggregator import ProviderAggregator
from ioc_enricher.mitre.mapper import MITREMapper
from ioc_enricher.models import IOCType, ProviderResult, ProviderStatus


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_provider(name: str, ioc_types: list[IOCType], result: ProviderResult):
    p = MagicMock()
    p.name = name
    p.supports = lambda t: t in ioc_types
    p.lookup_ip.return_value = result
    p.lookup_domain.return_value = result
    p.lookup_hash.return_value = result
    p.lookup_url.return_value = result
    p.lookup_email.return_value = result
    return p


def _success(provider: str, data: dict) -> ProviderResult:
    return ProviderResult(provider=provider, status=ProviderStatus.SUCCESS, data=data)


def _error(provider: str) -> ProviderResult:
    return ProviderResult(provider=provider, status=ProviderStatus.ERROR, error="fail")


# ---------------------------------------------------------------------------
# ProviderAggregator
# ---------------------------------------------------------------------------

class TestProviderAggregator:

    def test_queries_all_eligible_providers(self):
        r1 = _success("P1", {"x": 1})
        r2 = _success("P2", {"y": 2})
        p1 = _mock_provider("P1", [IOCType.IPV4], r1)
        p2 = _mock_provider("P2", [IOCType.IPV4], r2)

        agg = ProviderAggregator([p1, p2], max_workers=2)
        results = agg.query("8.8.8.8", IOCType.IPV4)

        assert "P1" in results
        assert "P2" in results
        assert results["P1"].data == {"x": 1}
        assert results["P2"].data == {"y": 2}

    def test_skips_ineligible_providers(self):
        r = _success("Email", {"a": 1})
        email_provider = _mock_provider("Email", [IOCType.EMAIL], r)

        agg = ProviderAggregator([email_provider], max_workers=1)
        results = agg.query("8.8.8.8", IOCType.IPV4)

        assert "Email" not in results

    def test_returns_empty_dict_for_unknown_type(self):
        p = _mock_provider("P", [IOCType.IPV4], _success("P", {}))
        agg = ProviderAggregator([p])
        # IOCType.UNKNOWN has no mapping
        results = agg.query("???", IOCType.UNKNOWN)
        assert results == {}

    def test_provider_exception_is_wrapped(self):
        p = MagicMock()
        p.name = "Crasher"
        p.supports = lambda t: True
        p.lookup_ip.side_effect = RuntimeError("boom")

        agg = ProviderAggregator([p], max_workers=1)
        results = agg.query("1.2.3.4", IOCType.IPV4)

        assert "Crasher" in results
        assert results["Crasher"].status == ProviderStatus.ERROR


# ---------------------------------------------------------------------------
# MITREMapper
# ---------------------------------------------------------------------------

class TestMITREMapper:

    def setup_method(self):
        self.mapper = MITREMapper()

    def test_empty_results_returns_empty(self):
        entries = self.mapper.map(IOCType.IPV4, {})
        assert entries == []

    def test_malicious_vt_hash_maps_execution(self):
        results = {
            "VirusTotal": _success("VirusTotal", {"malicious_count": 30, "total_engines": 70})
        }
        entries = self.mapper.map(IOCType.SHA256, results)
        ids = [e.technique_id for e in entries]
        assert "T1204" in ids  # User Execution

    def test_malicious_vt_ip_without_c2_evidence_does_not_map_c2(self):
        # Generic reputation is not evidence of C2 communication.
        results = {
            "VirusTotal": _success("VirusTotal", {"malicious_count": 30, "total_engines": 70})
        }
        entries = self.mapper.map(IOCType.IPV4, results)
        ids = [e.technique_id for e in entries]
        assert "T1071" not in ids

    def test_vt_c2_category_ip_maps_c2(self):
        results = {
            "VirusTotal": _success("VirusTotal", {
                "malicious_count": 30, "total_engines": 70,
                "categories": {"Vendor": "botnet command and control"},
            })
        }
        entries = self.mapper.map(IOCType.IPV4, results)
        ids = [e.technique_id for e in entries]
        assert "T1071" in ids  # C2

    def test_crowdsec_scan_behavior_maps_scanning(self):
        results = {
            "CrowdSec": _success("CrowdSec", {
            "reputation": "malicious", "behaviors": [{"name": "http:scan", "label": "HTTP Scan"}],
        })
        }
        entries = self.mapper.map(IOCType.IPV4, results)
        ids = [e.technique_id for e in entries]
        assert "T1595" in ids  # Active Scanning

    def test_tor_ip_maps_proxy(self):
        results = {
            "AbuseIPDB": _success("AbuseIPDB", {
                "is_tor": True, "abuse_confidence_score": 0, "total_reports": 0
            })
        }
        entries = self.mapper.map(IOCType.IPV4, results)
        ids = [e.technique_id for e in entries]
        assert "T1090" in ids  # Proxy

    def test_shodan_vulns_maps_exploitation(self):
        results = {
            "Shodan": _success("Shodan", {
                "ports": [80], "vulns": ["CVE-2021-1234"]
            })
        }
        entries = self.mapper.map(IOCType.IPV4, results)
        ids = [e.technique_id for e in entries]
        assert "T1190" in ids  # Exploit Public-Facing App

    def test_toxic_email_maps_phishing(self):
        results = {
            "ZeroBounce": _success("ZeroBounce", {"status": "do_not_mail", "sub_status": "toxic"})
        }
        entries = self.mapper.map(IOCType.EMAIL, results)
        ids = [e.technique_id for e in entries]
        assert "T1566" in ids  # Phishing

    @pytest.mark.parametrize("status, sub_status", [
        ("spamtrap", ""), ("abuse", ""), ("do_not_mail", "disposable"), ("invalid", "mailbox_not_found"),
    ])
    def test_other_zerobounce_statuses_map_nothing(self, status, sub_status):
        # Deliverability verdicts are not attack evidence; ZeroBounce has no
        # breach data, so Valid Accounts (T1078) is never inferred from it.
        results = {"ZeroBounce": _success("ZeroBounce", {"status": status, "sub_status": sub_status})}
        assert self.mapper.map(IOCType.EMAIL, results) == []

    def test_no_duplicate_technique_ids(self):
        """Multiple providers triggering the same technique should not duplicate."""
        results = {
            "VirusTotal": _success("VirusTotal", {"malicious_count": 10, "total_engines": 70}),
            "AbuseIPDB": _success("AbuseIPDB", {
                "is_tor": False, "abuse_confidence_score": 80, "total_reports": 10
            }),
            "AlienVault OTX": _success("AlienVault OTX", {"pulse_count": 5}),
        }
        entries = self.mapper.map(IOCType.IPV4, results)
        ids = [e.technique_id for e in entries]
        assert len(ids) == len(set(ids))  # no duplicates
