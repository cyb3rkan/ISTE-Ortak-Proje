"""
Tests for ioc_enricher.core.scoring — deterministic risk scorer.
"""
import pytest

from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import ProviderResult, ProviderStatus, RiskLevel


def _make_result(provider: str, data: dict) -> ProviderResult:
    return ProviderResult(
        provider=provider,
        status=ProviderStatus.SUCCESS,
        data=data,
    )


def _make_failed(provider: str) -> ProviderResult:
    return ProviderResult(
        provider=provider,
        status=ProviderStatus.ERROR,
        error="Connection refused",
    )


class TestRiskLevel:
    @pytest.mark.parametrize("score,expected", [
        (0, RiskLevel.LOW),
        (20, RiskLevel.LOW),
        (21, RiskLevel.MEDIUM),
        (50, RiskLevel.MEDIUM),
        (51, RiskLevel.HIGH),
        (80, RiskLevel.HIGH),
        (81, RiskLevel.CRITICAL),
        (100, RiskLevel.CRITICAL),
    ])
    def test_from_score(self, score: int, expected: RiskLevel):
        assert RiskLevel.from_score(score) == expected


class TestRiskScorer:

    def setup_method(self):
        self.scorer = RiskScorer()

    def test_empty_results_score_zero(self):
        risk = self.scorer.score({})
        assert risk.score == 0
        assert risk.level == RiskLevel.LOW

    def test_no_detections_virustotal(self):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_engines": 70,
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.virustotal == 0

    def test_all_engines_malicious_caps_at_35(self):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 70,
                "suspicious_count": 0,
                "total_engines": 70,
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.virustotal == 35

    def test_partial_detections(self):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 7,
                "suspicious_count": 0,
                "total_engines": 70,
            })
        }
        risk = self.scorer.score(results)
        # 10% ratio → 10% * 35 = 3
        assert risk.breakdown.virustotal == 3

    def test_abuseipdb_high_score(self):
        results = {
            "AbuseIPDB": _make_result("AbuseIPDB", {
                "abuse_confidence_score": 100,
                "total_reports": 50,
                "is_tor": False,
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.abuseipdb == 25

    def test_abuseipdb_tor_adds_points(self):
        results = {
            "AbuseIPDB": _make_result("AbuseIPDB", {
                "abuse_confidence_score": 0,
                "total_reports": 0,
                "is_tor": True,
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.abuseipdb == 5

    def test_otx_many_pulses_max(self):
        results = {
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 20})
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.otx == 15

    def test_otx_zero_pulses(self):
        results = {
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 0})
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.otx == 0

    def test_shodan_high_risk_port(self):
        results = {
            "Shodan": _make_result("Shodan", {
                "ports": [3389, 22],  # both high-risk
                "vulns": [],
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.shodan > 0

    def test_shodan_cves_add_points(self):
        results = {
            "Shodan": _make_result("Shodan", {
                "ports": [80],
                "vulns": ["CVE-2021-1234", "CVE-2022-5678"],
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.shodan > 0

    def test_greynoise_malicious(self):
        results = {
            "GreyNoise": _make_result("GreyNoise", {
                "classification": "malicious",
                "noise": True,
                "riot": False,
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.greynoise == 10

    def test_greynoise_riot_zero(self):
        results = {
            "GreyNoise": _make_result("GreyNoise", {
                "classification": "benign",
                "noise": False,
                "riot": True,
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.greynoise == 0

    def test_zerobounce_toxic(self):
        results = {
            "ZeroBounce": _make_result("ZeroBounce", {
                "status": "do_not_mail",
                "sub_status": "toxic",
                "domain_age_days": 9000,
            })
        }
        risk = self.scorer.score(results)
        assert risk.breakdown.zerobounce == 3

    def test_failed_provider_contributes_zero(self):
        results = {
            "VirusTotal": _make_failed("VirusTotal"),
            "AbuseIPDB": _make_failed("AbuseIPDB"),
        }
        risk = self.scorer.score(results)
        assert risk.score == 0

    def test_total_caps_at_100(self):
        """All providers at maximum shouldn't produce score > 100."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 70, "suspicious_count": 70, "total_engines": 70
            }),
            "AbuseIPDB": _make_result("AbuseIPDB", {
                "abuse_confidence_score": 100, "total_reports": 999, "is_tor": True
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 999}),
            "Shodan": _make_result("Shodan", {
                "ports": list(range(1, 50)),
                "vulns": ["CVE-" + str(i) for i in range(20)],
            }),
            "GreyNoise": _make_result("GreyNoise", {
                "classification": "malicious", "noise": True, "riot": False
            }),
            "ZeroBounce": _make_result("ZeroBounce", {
                "status": "spamtrap", "sub_status": "toxic", "domain_age_days": 1,
            }),
        }
        risk = self.scorer.score(results)
        assert risk.score <= 100

    def test_reasons_non_empty_on_threat(self):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 30, "suspicious_count": 0, "total_engines": 70
            })
        }
        risk = self.scorer.score(results)
        assert len(risk.reasons) > 0


# A SHA-256 that is *not* the EICAR test hash — used to validate that strong
# reputation evidence on a non-test hash lifts the score into HIGH/CRITICAL.
_NON_EICAR_SHA256 = "a" * 64


class TestHashModeFloor:
    """
    Hash-mode calibration: strong reputation evidence must lift the score
    past the per-provider envelope into HIGH / CRITICAL territory.
    """

    def setup_method(self):
        self.scorer = RiskScorer()

    def test_strong_vt_only_reaches_high(self):
        """VT 65/75 alone — no OTX — must clear the HIGH threshold (51+)."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 65,
                "suspicious_count": 0,
                "total_engines": 75,
            }),
        }
        risk = self.scorer.score(
            results, ioc_value=_NON_EICAR_SHA256, ioc_type=IOCType.SHA256
        )
        assert risk.score >= 85
        assert risk.level == RiskLevel.CRITICAL
        assert risk.evidence_strength in ("strong", "very_strong")
        assert risk.detection_confidence >= 0.55
        assert risk.is_known_test_file is False

    def test_strong_vt_plus_otx_corroboration(self):
        """VT 65/75 + OTX 50 pulses → floor 90, det_conf >= 0.80."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 65,
                "suspicious_count": 0,
                "total_engines": 75,
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 50}),
        }
        risk = self.scorer.score(
            results, ioc_value=_NON_EICAR_SHA256, ioc_type=IOCType.SHA256
        )
        assert risk.score >= 90
        assert risk.level == RiskLevel.CRITICAL
        assert risk.evidence_strength == "very_strong"
        assert risk.detection_confidence >= 0.80
        assert risk.vt_detection_ratio is not None
        assert 0.85 <= risk.vt_detection_ratio <= 0.90

    def test_moderate_vt_signal_medium_floor(self):
        """VT 8/30 (ratio 0.26, 5+ malicious) → MEDIUM floor 55."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 8,
                "suspicious_count": 0,
                "total_engines": 30,
            }),
        }
        risk = self.scorer.score(
            results, ioc_value=_NON_EICAR_SHA256, ioc_type=IOCType.SHA256
        )
        assert risk.score >= 55
        assert risk.level in (RiskLevel.MEDIUM, RiskLevel.HIGH)

    def test_weak_single_provider_does_not_spike(self):
        """1/70 VT + nothing else must stay LOW — no false escalation."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 1,
                "suspicious_count": 0,
                "total_engines": 70,
            }),
        }
        risk = self.scorer.score(
            results, ioc_value=_NON_EICAR_SHA256, ioc_type=IOCType.SHA256
        )
        assert risk.score <= 20
        assert risk.level == RiskLevel.LOW

    def test_ip_path_unaffected_by_hash_floor(self):
        """IP-type IOCs must not get the hash floor."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 65,
                "suspicious_count": 0,
                "total_engines": 75,
            }),
        }
        # IP type: the count-based IP / domain floor applies, not the hash one.
        risk = self.scorer.score(
            results, ioc_value="1.2.3.4", ioc_type=IOCType.IPV4
        )
        assert risk.score == 60
        assert risk.applied_floors == ["network_vt_floor"]

    def test_no_ioc_type_keeps_legacy_behaviour(self):
        """Backward compat: scoring without ioc_type matches the old envelope."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 65,
                "suspicious_count": 0,
                "total_engines": 75,
            }),
        }
        risk = self.scorer.score(results)
        # No floor → strictly per-provider points (≈30 for VT here).
        assert risk.score <= 40
        assert risk.is_known_test_file is False


class TestEicarRecognition:
    """
    EICAR test-file hashes must be recognised and tagged — but their score
    is NOT artificially suppressed; the operational note and is_known_test_file
    flag let the AI/UI re-frame the verdict.
    """

    def setup_method(self):
        self.scorer = RiskScorer()

    @pytest.mark.parametrize("ioc_value,ioc_type", [
        ("44d88612fea8a8f36de82e1278abb02f", IOCType.MD5),
        ("44D88612FEA8A8F36DE82E1278ABB02F", IOCType.MD5),  # case-insensitive
        ("3395856ce81f2b7382dee72602f798b642f14140", IOCType.SHA1),
        (
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            IOCType.SHA256,
        ),
    ])
    def test_known_eicar_hashes_tagged(self, ioc_value, ioc_type):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 65,
                "suspicious_count": 0,
                "total_engines": 75,
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 50}),
        }
        risk = self.scorer.score(results, ioc_value=ioc_value, ioc_type=ioc_type)

        assert risk.is_known_test_file is True
        assert risk.test_file_family == "EICAR"
        assert risk.operational_risk_note is not None
        assert "test file" in risk.operational_risk_note.lower()
        assert risk.detection_confidence >= 0.90

    def test_eicar_no_panic_in_reasons(self):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 65,
                "suspicious_count": 0,
                "total_engines": 75,
            }),
        }
        risk = self.scorer.score(
            results,
            ioc_value="44d88612fea8a8f36de82e1278abb02f",
            ioc_type=IOCType.MD5,
        )
        joined = " ".join(risk.reasons).lower()
        # The reasons list should mention test-file recognition.
        assert "eicar test dosyası tanındı" in joined

    def test_eicar_only_applies_for_hash_types(self):
        """Even if the value happens to look hex-ish, non-hash types stay clean."""
        results = {}
        risk = self.scorer.score(
            results,
            ioc_value="44d88612fea8a8f36de82e1278abb02f",
            ioc_type=IOCType.DOMAIN,
        )
        assert risk.is_known_test_file is False
        assert risk.test_file_family is None


class TestDetectionConfidenceCalibration:
    """
    Detection confidence should reflect *signal quality*, not just whether
    providers responded. 8.8.8.8-style benign + strong-evidence-style
    malicious must both produce sensible numbers.
    """

    def setup_method(self):
        self.scorer = RiskScorer()

    def test_benign_ip_stays_low_risk(self):
        """8.8.8.8-style: GreyNoise RIOT + clean providers → LOW risk."""
        results = {
            "GreyNoise": _make_result("GreyNoise", {
                "classification": "benign",
                "noise": False,
                "riot": True,
            }),
            "AbuseIPDB": _make_result("AbuseIPDB", {
                "abuse_confidence_score": 0,
                "total_reports": 0,
                "is_tor": False,
            }),
        }
        risk = self.scorer.score(
            results, ioc_value="8.8.8.8", ioc_type=IOCType.IPV4
        )
        assert risk.score <= 20
        assert risk.level == RiskLevel.LOW

    def test_strong_evidence_gives_high_confidence(self):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 65, "suspicious_count": 0, "total_engines": 75,
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 50}),
        }
        risk = self.scorer.score(
            results, ioc_value=_NON_EICAR_SHA256, ioc_type=IOCType.SHA256
        )
        # Old behaviour returned ~0.33 here — the new calibration must do
        # significantly better.
        assert risk.detection_confidence >= 0.80

    def test_sparse_signal_does_not_inflate_confidence(self):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 1, "suspicious_count": 0, "total_engines": 70,
            }),
        }
        risk = self.scorer.score(
            results, ioc_value=_NON_EICAR_SHA256, ioc_type=IOCType.SHA256
        )
        assert risk.detection_confidence <= 0.30


class TestUrlScoringCalibration:
    """
    URL-mode floors must lift payload URLs (IP + non-standard port + shell
    extension + provider corroboration) out of LOW without inflating
    benign HTTPS domains or non-standard-port-only URLs.
    """

    def setup_method(self):
        self.scorer = RiskScorer()

    def test_payload_url_promotes_above_low(self):
        """http://125.41.7.180:43429/bin.sh with VT 11/92 + known infection."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 11,
                "suspicious_count": 0,
                "total_engines": 92,
                "categories": {"Dr.Web": "known infection source"},
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 1}),
        }
        risk = self.scorer.score(
            results,
            ioc_value="http://125.41.7.180:43429/bin.sh",
            ioc_type=IOCType.URL,
        )
        assert risk.score >= 60
        assert risk.level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
        assert risk.detection_confidence >= 0.55
        assert risk.evidence_strength in ("moderate", "strong", "very_strong")
        # Signal tokens must be carried through.
        tokens = set(risk.url_pattern_signals or [])
        assert "ip_based_url" in tokens
        assert "non_standard_port" in tokens
        assert "script_payload" in tokens
        assert "suspicious_path" in tokens
        # Categories normalised.
        assert "known infection source" in (risk.suspicious_categories or [])

    def test_urlhaus_pattern_no_category_still_medium(self):
        """http://111.185.147.232:56664/bin.sh with VT 8/90 — no category."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 8,
                "suspicious_count": 0,
                "total_engines": 90,
                "categories": {},
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 1}),
        }
        risk = self.scorer.score(
            results,
            ioc_value="http://111.185.147.232:56664/bin.sh",
            ioc_type=IOCType.URL,
        )
        assert risk.score >= 45
        assert risk.level != RiskLevel.LOW

    def test_benign_https_domain_stays_low(self):
        """https://github.com/ must not be inflated by pattern rules."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_engines": 90,
                "categories": {},
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 0}),
        }
        risk = self.scorer.score(
            results,
            ioc_value="https://github.com/",
            ioc_type=IOCType.URL,
        )
        assert risk.level == RiskLevel.LOW
        assert risk.score <= 20
        # Benign host token may appear; pattern lift is suppressed.
        tokens = set(risk.url_pattern_signals or [])
        assert "benign_host" in tokens

    def test_non_standard_port_alone_does_not_explode(self):
        """http://example.com:8080/status with no provider hits stays LOW."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_engines": 80,
                "categories": {},
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 0}),
        }
        risk = self.scorer.score(
            results,
            ioc_value="http://example.com:8080/status",
            ioc_type=IOCType.URL,
        )
        # Non-standard port alone must not promote past MEDIUM, and never HIGH.
        assert risk.level in (RiskLevel.LOW, RiskLevel.MEDIUM)
        assert risk.level != RiskLevel.HIGH
        assert risk.level != RiskLevel.CRITICAL
        # Pattern-only additive cap also keeps the absolute score down.
        assert risk.score <= 35

    def test_known_infection_category_plus_vt_promotes_medium(self):
        """category='known infection source' + VT 6/80 → MEDIUM at least."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 6,
                "suspicious_count": 0,
                "total_engines": 80,
                "categories": {"Vendor": "known infection source"},
            }),
        }
        risk = self.scorer.score(
            results,
            ioc_value="http://example.org/foo",  # domain, no pattern tokens
            ioc_type=IOCType.URL,
        )
        assert risk.score >= 50
        assert risk.level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
        assert "known infection source" in (risk.suspicious_categories or [])

    def test_url_high_grade_combination_reaches_high(self):
        """IP + .sh + known infection + VT 12/90 → HIGH (floor 70)."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 12,
                "suspicious_count": 0,
                "total_engines": 90,
                "categories": {"V": "known infection source"},
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 3}),
        }
        risk = self.scorer.score(
            results,
            ioc_value="http://203.0.113.55:54321/bin.sh",
            ioc_type=IOCType.URL,
        )
        assert risk.score >= 70
        assert risk.level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


class TestUrlPhishingDownloadSignals:
    """zoom.web-interviews.live-style multi-signal phishing URL must land
    in MEDIUM, surface applied_floors, and supply a calibration note."""

    def setup_method(self):
        self.scorer = RiskScorer()

    def _zoom_results(self):
        return {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 14,
                "suspicious_count": 1,
                "total_engines": 92,
                "categories": {
                    "Forcepoint ThreatSeeker": "suspicious",
                    "Sophos": "phishing and fraud",
                    "Bitdefender": "newly registered websites",
                },
                "status": 200,
                "content_type": "application/octet-stream",
                "tags": ["downloads-doc"],
                "last_analysis_date": 1716000000,
            }),
            "AlienVault OTX": _make_result("AlienVault OTX", {"pulse_count": 2}),
        }

    def test_zoom_phishing_url_is_medium_with_calibration(self):
        risk = self.scorer.score(
            self._zoom_results(),
            ioc_value="https://zoom.web-interviews.live/download.php",
            ioc_type=IOCType.URL,
        )
        # The verdict must clear LOW and sit in the corroborated band
        # (MEDIUM or HIGH depending on the sum of applied floors).
        # CRITICAL would be wrong here — VT detection ratio is only ~15%.
        assert risk.level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
        assert risk.level != RiskLevel.LOW
        assert risk.level != RiskLevel.CRITICAL
        assert risk.score >= 50
        # evidence_strength must NOT be weak — VT + phishing + OTX is moderate.
        assert risk.evidence_strength in ("moderate", "strong", "very_strong")
        # Category normalisation picked up phishing AND newly-registered.
        cats = set(risk.suspicious_categories or [])
        assert "phishing" in cats or "fraud" in cats
        # Applied floors record which deterministic rules fired.
        floors = set(risk.applied_floors or [])
        assert "phishing_fraud_category" in floors
        assert (
            "phishing_fraud_plus_vt_floor" in floors
            or "phishing_otx_corroboration_floor" in floors
        )
        # Calibration note is present (final score > provider envelope).
        assert risk.calibration_note is not None
        assert "deterministic" in risk.calibration_note.lower()

    def test_zoom_url_breakdown_total_lower_than_final(self):
        risk = self.scorer.score(
            self._zoom_results(),
            ioc_value="https://zoom.web-interviews.live/download.php",
            ioc_type=IOCType.URL,
        )
        envelope = risk.breakdown.total()
        assert risk.score > envelope, (
            "URL floors must lift the final score above the provider envelope"
        )

    def test_zoom_url_evidence_summary_carries_signals(self):
        """The downstream AI prompt context must see status/content_type/tags."""
        risk = self.scorer.score(
            self._zoom_results(),
            ioc_value="https://zoom.web-interviews.live/download.php",
            ioc_type=IOCType.URL,
        )
        # url_pattern_signals must include download-path token via
        # suspicious_path detection (download.php matches).
        assert "suspicious_path" in (risk.url_pattern_signals or [])

    def test_download_php_plus_binary_content_type_lifts_score(self):
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 6,
                "suspicious_count": 0,
                "total_engines": 90,
                "categories": {"V": "phishing"},
                "status": 200,
                "content_type": "application/octet-stream",
                "tags": [],
            }),
        }
        risk = self.scorer.score(
            results,
            ioc_value="https://example.com/download.php",
            ioc_type=IOCType.URL,
        )
        floors = set(risk.applied_floors or [])
        assert "download_binary_content_type" in floors
        assert risk.score >= 45

    def test_suspicious_vt_count_does_not_get_called_malicious(self):
        """5 malicious + 4 suspicious should NOT be reported as 9 malicious;
        the scorer keeps the distinction and detection_confidence reflects it."""
        results = {
            "VirusTotal": _make_result("VirusTotal", {
                "malicious_count": 5,
                "suspicious_count": 4,
                "total_engines": 80,
                "categories": {},
            }),
        }
        risk = self.scorer.score(
            results,
            ioc_value="https://example.org/foo",
            ioc_type=IOCType.URL,
        )
        # vt_detection_ratio reflects malicious only (5/80), never adds suspicious.
        assert risk.vt_detection_ratio is not None
        assert abs(risk.vt_detection_ratio - 5 / 80) < 1e-6


class TestUrlBenignRegression:
    """8.8.8.8-like benign IP and other no-signal cases must not regress."""

    def setup_method(self):
        self.scorer = RiskScorer()

    def test_benign_ip_unaffected_by_url_changes(self):
        results = {
            "GreyNoise": _make_result("GreyNoise", {
                "classification": "benign",
                "noise": False,
                "riot": True,
            }),
            "AbuseIPDB": _make_result("AbuseIPDB", {
                "abuse_confidence_score": 0,
                "total_reports": 0,
                "is_tor": False,
            }),
        }
        risk = self.scorer.score(
            results, ioc_value="8.8.8.8", ioc_type=IOCType.IPV4
        )
        assert risk.level == RiskLevel.LOW
        # IP IOC must never get URL signals applied.
        assert risk.url_pattern_signals == []
        assert risk.suspicious_categories == []
