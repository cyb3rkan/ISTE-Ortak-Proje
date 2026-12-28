"""
CrowdSec CTI: response contract, monthly quota, scoring and key check.

No test reaches the network: the HTTP session is always a mock (the free key
answers 120 requests a month).
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from ioc_enricher.core import completion
from ioc_enricher.core.scoring import RiskScorer
from ioc_enricher.mitre.mapper import MITREMapper
from ioc_enricher.models import IOCType, ProviderResult, ProviderStatus
from ioc_enricher.providers import CrowdSecProvider
from ioc_enricher.utils import rate_limiter
from ioc_enricher.web.api.security import provider_key_check

_KEY = "fake-crowdsec-key-9f8e7d"
_IP = "203.0.113.7"
_NOW = datetime(2026, 12, 28, tzinfo=timezone.utc)

#: The documented CTI object (docs.crowdsec.net/u/cti_api/taxonomy/cti_object).
_BODY = {
    "ip": _IP, "ip_range": "203.0.113.0/24", "ip_range_score": 5,
    "reputation": "malicious", "confidence": "high",
    "background_noise": "high", "background_noise_score": 10,
    "as_name": "Example Hosting", "as_num": 64500,
    "location": {"country": "FR", "city": None, "latitude": 48.8, "longitude": 2.3},
    "reverse_dns": None, "proxy_or_vpn": False,
    "behaviors": [
        {"name": "http:scan", "label": "HTTP Scan", "description": "..."},
        {"name": "ssh:bruteforce", "label": "SSH Bruteforce", "description": "..."},
    ],
    "history": {"first_seen": "2026-05-28T16:00:00+00:00",
                "last_seen": "2026-12-15T05:45:00+00:00", "full_age": 214, "days_age": 200},
    "classifications": {"false_positives": [], "classifications": [
        {"name": "proxy:vpn", "label": "VPN", "description": "..."}]},
    "scores": {"overall": {"aggressiveness": 5, "threat": 2, "trust": 4, "anomaly": 0, "total": 4}},
}
_FALSE_POSITIVE = {"name": "seo:crawler", "label": "SEO crawler", "description": "..."}


def _resp(status, body=None, headers=None):
    resp = MagicMock()
    resp.status_code = status
    resp.headers = dict(headers or {})
    resp.json.return_value = {} if body is None else body
    return resp


class _Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def _limiter(clock, **kwargs):
    def sleep(seconds):
        clock.now += seconds
    return rate_limiter.RateLimiter({}, max_wait=20.0, clock=clock, sleep=sleep, **kwargs)


def _provider(*responses, limiter=None, key=_KEY):
    clock = _Clock()
    provider = CrowdSecProvider(api_key=key, timeout=5, rate_limiter=limiter or _limiter(clock))
    provider._session.request = MagicMock(side_effect=list(responses))
    return provider


def _with(**changes):
    body = copy.deepcopy(_BODY)
    body.update(changes)
    return body


def _look_up(body):
    return _provider(_resp(200, body)).lookup_ip(_IP)


# --- contract ------------------------------------------------------------------------

def test_one_request_to_the_documented_endpoint():
    provider = _provider(_resp(200, _BODY))
    provider.lookup_ip(_IP)
    (call,) = provider._session.request.call_args_list
    assert call.args == ("GET", f"https://cti.api.crowdsec.net/v2/smoke/{_IP}")
    assert provider._session.headers["x-api-key"] == _KEY
    # A retry by the HTTP library would be charged to the monthly quota too.
    assert provider._session.get_adapter("https://x").max_retries.total == 0


def test_only_ip_addresses_are_supported():
    assert CrowdSecProvider.SUPPORTED_IOC_TYPES == {IOCType.IPV4, IOCType.IPV6}


def test_every_field_is_read():
    result = _look_up(_BODY)
    assert result.status == ProviderStatus.SUCCESS
    assert result.data == {
        "ip": _IP, "reputation": "malicious", "confidence": "high",
        "background_noise": "high", "background_noise_score": 10,
        "scores_overall": {"aggressiveness": 5, "threat": 2, "trust": 4, "anomaly": 0, "total": 4},
        "behaviors": [{"name": "http:scan", "label": "HTTP Scan"},
                      {"name": "ssh:bruteforce", "label": "SSH Bruteforce"}],
        "false_positives": [], "classifications": [{"name": "proxy:vpn", "label": "VPN"}],
        "first_seen": "2026-05-28T16:00:00+00:00", "last_seen": "2026-12-15T05:45:00+00:00",
        "proxy_or_vpn": False, "as_name": "Example Hosting", "as_num": 64500, "country": "FR",
    }


def test_nullable_and_absent_fields_are_accepted():
    data = _look_up({"reputation": "unknown", "confidence": None, "background_noise": None,
                     "background_noise_score": None}).data
    assert data["reputation"] == "unknown"
    assert data["behaviors"] == data["false_positives"] == data["classifications"] == []
    assert data["proxy_or_vpn"] is None and data["country"] is None
    assert set(data["scores_overall"].values()) == {None}


@pytest.mark.parametrize("body", [
    pytest.param(_with(reputation="evil"), id="reputation-value"),
    pytest.param(_with(reputation=None), id="reputation-null"),
    pytest.param(_with(reputation=["malicious"]), id="reputation-type"),
    pytest.param(_with(confidence="certain"), id="confidence"),
    pytest.param(_with(background_noise=3), id="noise"),
    pytest.param(_with(background_noise_score=11), id="noise-score-range"),
    pytest.param(_with(background_noise_score="10"), id="noise-score-type"),
    pytest.param(_with(background_noise_score=float("nan")), id="noise-score-nan"),
    pytest.param(_with(background_noise_score=True), id="noise-score-bool"),
    pytest.param(_with(scores={"overall": {"total": 6}}), id="score-range"),
    pytest.param(_with(scores=[1]), id="scores-type"),
    pytest.param(_with(scores={"overall": "high"}), id="overall-type"),
    pytest.param(_with(behaviors={"name": "x"}), id="behaviors-type"),
    pytest.param(_with(behaviors=["http:scan"]), id="behaviors-items"),
    pytest.param(_with(classifications={"false_positives": "seo:crawler"}), id="false-positives"),
    pytest.param(_with(classifications={"classifications": [{"label": "x"}]}), id="no-name"),
    pytest.param(_with(classifications=[]), id="classifications-type"),
])
def test_an_unexpected_value_is_an_error_not_a_crash(body):
    result = _look_up(body)
    assert (result.status, result.data) == (ProviderStatus.ERROR, None)
    assert result.error.startswith("Invalid response from CrowdSec")
    assert "evil" not in result.error and "certain" not in result.error  # never quotes data


def test_a_malformed_context_field_is_dropped():
    data = _look_up(_with(as_name=5, as_num="AS1", location="FR", history=None,
                          proxy_or_vpn="true")).data
    assert [data[k] for k in ("as_name", "as_num", "country", "first_seen", "proxy_or_vpn")] == [None] * 5


def test_no_record_is_no_evidence():
    result = _provider(_resp(404, {"message": "IP address information not found"})).lookup_ip(_IP)
    assert (result.status, result.data) == (ProviderStatus.NOT_FOUND, None)
    assert "no record" in result.error


# --- monthly quota -------------------------------------------------------------------------

def test_a_used_up_quota_is_given_up_and_not_asked_again():
    clock = _Clock()
    limiter = _limiter(clock)
    first = _provider(_resp(429, {"message": "Limit Exceeded"}), limiter=limiter)
    result = first.lookup_ip(_IP)
    assert (result.status, result.failure) == (ProviderStatus.RATE_LIMITED, "monthly_quota")

    # Another IP, by another request's provider with the same key: nothing is
    # sent, and it is not taken for a per-minute limit either.
    second = _provider(limiter=limiter)
    held = second.lookup_ip("203.0.113.8")
    assert held.failure == "monthly_quota"
    second._session.request.assert_not_called()

    def slot(name):
        return 0.0, False

    for missing in (result, held):
        assert completion.missing_state(missing) == ("failed", "monthly_quota")
        state = completion.describe({"CrowdSec": missing}, slot,
                                    _NOW, cacheable=True)
        assert (state.state, state.retryable, state.retry_after_seconds) == ("failed", False, None)
        assert completion.due_providers({"CrowdSec": missing}, slot, _NOW, 20.0) == []
        assert not completion.is_waiting(state)

    # Another user's key is not affected, and this one is tried again later.
    other = _provider(_resp(200, _BODY), limiter=limiter, key="another-key")
    assert other.lookup_ip(_IP).is_success()
    clock.now += rate_limiter.MONTHLY_PROBE_SECONDS
    later = _provider(_resp(200, _BODY), limiter=limiter)
    assert later.lookup_ip(_IP).is_success()


def test_our_own_pacing_is_still_a_minute_limit():
    clock = _Clock()
    limiter = rate_limiter.RateLimiter(
        {"CrowdSec": (1, 1)}, max_wait=0.0, clock=clock, sleep=lambda s: None)
    provider = _provider(_resp(200, _BODY), limiter=limiter)
    assert provider.lookup_ip(_IP).is_success()
    assert completion.missing_state(provider.lookup_ip(_IP)) == ("pending", "minute_limit")


# --- scoring ----------------------------------------------------------------------------------

def _ok(name, **data):
    return ProviderResult(provider=name, status=ProviderStatus.SUCCESS, data=data)


def _risk(*results):
    return RiskScorer().score({r.provider: r for r in results}, ioc_value=_IP, ioc_type=IOCType.IPV4)


@pytest.mark.parametrize("reputation, points", [
    ("malicious", 10), ("suspicious", 3), ("known", 0), ("unknown", 0), ("safe", 0), ("benign", 0),
])
def test_points_by_reputation(reputation, points):
    assert _risk(_ok("CrowdSec", reputation=reputation)).breakdown.crowdsec == points


def test_the_malicious_signal_does_not_depend_on_the_weight(monkeypatch):
    from ioc_enricher.core import scoring

    monkeypatch.setattr(scoring, "_CROWDSEC_POINTS", {"malicious": 0, "suspicious": 0})
    assert _risk(_ok("CrowdSec", reputation="malicious")).evidence_strength == "moderate"
    assert _risk(_ok("CrowdSec", reputation="known")).evidence_strength == "none"


_VT = _ok("VirusTotal", malicious_count=12, suspicious_count=0, total_engines=90)


@pytest.mark.parametrize("data", [
    {"reputation": "safe"}, {"reputation": "benign"},
    {"reputation": "malicious", "false_positives": [_FALSE_POSITIVE]},
])
def test_an_ip_crowdsec_vouches_for_goes_to_a_human(data):
    risk = _risk(_VT, _ok("CrowdSec", **data))
    assert risk.breakdown.crowdsec == 0
    assert risk.applied_floors == [] and risk.score == risk.breakdown.total()
    assert (risk.requires_human_review, risk.review_cause) == (True, "conflict")


@pytest.mark.parametrize("reputation", ["malicious", "suspicious", "known", "unknown"])
def test_other_reputations_leave_the_floor_alone(reputation):
    risk = _risk(_VT, _ok("CrowdSec", reputation=reputation, false_positives=[]))
    assert risk.score == 60 and risk.review_cause is None


def test_unknown_reputation_is_no_verdict():
    risk = _risk(_ok("CrowdSec", reputation="unknown"))
    assert risk.evidence_status == "insufficient_data"
    assert risk.provider_coverage["not_found"] == 1


@pytest.mark.parametrize("false_positives, techniques", [([], ["T1595"]), ([_FALSE_POSITIVE], [])])
def test_scanning_behaviour_maps_to_active_scanning(false_positives, techniques):
    result = _ok("CrowdSec", reputation="malicious", behaviors=_BODY["behaviors"],
                 false_positives=false_positives)
    entries = MITREMapper().map(IOCType.IPV4, {"CrowdSec": result})
    assert [e.technique_id for e in entries] == techniques


# --- key check -----------------------------------------------------------------------------------

@pytest.mark.parametrize("response, expected", [
    (_resp(200, _BODY), "verified"),
    (_resp(404, {"message": "not found"}), "verified"),
    (_resp(403, {"message": "Forbidden"}), "invalid"),  # how CrowdSec refuses a key
    (_resp(429, {"message": "Limit Exceeded"}), "rate_limited"),
    (_resp(500), "provider_unreachable"),
])
def test_key_check_status(monkeypatch, response, expected):
    provider = _provider(response)
    monkeypatch.setitem(provider_key_check._PROBES, "crowdsec",
                        (lambda **_: provider, "lookup_ip", "8.8.8.8"))
    assert provider_key_check.check_provider_key("crowdsec", _KEY) == expected


def test_the_key_never_reaches_a_result():
    result = _provider(_resp(403, {"message": "Forbidden"})).lookup_ip(_IP)
    assert result.failure == "key_rejected"
    assert _KEY not in json.dumps(result.to_dict())
