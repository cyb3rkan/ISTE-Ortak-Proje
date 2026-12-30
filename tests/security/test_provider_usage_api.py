"""
Provider usage: requests really sent with a user's own keys are counted, and
the quota a provider states is kept. Every provider request is fake: urllib3's
connection (or ``requests``) is replaced, nothing leaves the machine.
"""
from __future__ import annotations

import json
import logging
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest
import requests
import urllib3

from ioc_enricher.enricher import IOCEnricher
from ioc_enricher.models.ioc import IOCType
from ioc_enricher.providers import base as provider_base
from ioc_enricher.providers.abuseipdb import AbuseIPDBProvider
from ioc_enricher.providers.usage import QuotaReading, UsageMeter
from ioc_enricher.utils.cache import Cache
from ioc_enricher.utils.rate_limiter import RateLimiter
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security import provider_quota
from ioc_enricher.web.api.security.provider_key_check import check_provider_key
from ioc_enricher.web.api.security.provider_key_vault import generate_key
from ioc_enricher.web.api.security.provider_usage import ProviderUsageStore
from ioc_enricher.web.report_store import ReportStore
from ioc_enricher.web.service import EnrichmentService

from .test_admin_levels_api import _API, _as, _err, _sql, build, hashes  # noqa: F401 (fixtures)

# Endings that no date or number can contain by chance.
_VT = secrets.token_hex(30) + "fade"
_AB = "ab" + secrets.token_hex(39)
_ZB = "zb" + secrets.token_hex(13) + "beef"
_IOC = "203.0.113.7"
_USAGE = f"{_API}/me/provider-usage"
_KEYS = f"{_API}/me/provider-keys"
_ABUSE_OK = {"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
_VT_OK = {"data": {"attributes": {"last_analysis_stats": {
    "malicious": 0, "suspicious": 0, "harmless": 60, "undetected": 20}}}}


class Wire:
    """Answers for ``requests.Session.request``, by host; counts what was sent."""

    def __init__(self):
        self.sent, self.answers = [], {}

    def request(self, session, method, url, **kwargs):
        host = url.split("/")[2]
        self.sent.append(host)
        answer = self.answers.get(host, (200, _VT_OK if "virustotal" in host else _ABUSE_OK, {}))
        if isinstance(answer, Exception):
            raise answer
        status, body, headers = answer[:3]
        history = answer[3] if len(answer) > 3 else ()
        return SimpleNamespace(
            status_code=status, headers=headers, json=lambda: body,
            raw=SimpleNamespace(retries=SimpleNamespace(history=history)))


@pytest.fixture()
def wire(monkeypatch):
    wire = Wire()
    monkeypatch.setattr(requests.Session, "request", lambda s, m, u, **k: wire.request(s, m, u, **k))
    monkeypatch.setattr(provider_base, "_default_limiter", RateLimiter(limits={
        "VirusTotal": (1000, 1000), "AbuseIPDB": (1000, 1000), "ZeroBounce": (1000, 1000)}))
    return wire


@pytest.fixture()
def env(build, tmp_path, wire):  # noqa: F811
    env = build(provider_key_encryption_key=generate_key())
    env.enricher = IOCEnricher(cache=Cache(cache_dir=tmp_path / "cache", enabled=True), auto_ai=False)
    service = EnrichmentService(enricher=env.enricher, report_store=ReportStore(base_dir=tmp_path / "r"))
    env.app.dependency_overrides[get_enrichment_service] = lambda: service
    env.app.state.provider_key_checker = lambda provider, key: "verified"
    env.wire, env.usage = wire, ProviderUsageStore(env.store)
    return env


def _save(env, who, provider, key):
    resp = env.client.post(f"{_KEYS}/{provider}", headers=_as(env, who), json={"api_key": key})
    assert resp.status_code == 200, resp.text


def _row(env, who, provider):
    body = env.client.get(_USAGE, headers=_as(env, who)).json()
    return next(r for r in body["providers"] if r["provider"] == provider)


def _enrich(env, who, ioc=_IOC, **extra):
    resp = env.client.post(f"{_API}/enrich", headers=_as(env, who), json={"ioc": ioc, **extra})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _refresh(env, who, provider):
    return env.client.post(f"{_USAGE}/{provider}/refresh", headers=_as(env, who))


def _nonce(env, who, provider):
    return next(r.nonce for r in env.store.list_provider_keys(env.ids[who]) if r.provider == provider)


# --- counting ---------------------------------------------------------------------------

def test_sent_requests_are_counted_and_cached_answers_are_not(env):
    _save(env, "member", "virustotal", _VT)
    _save(env, "member", "abuseipdb", _AB)
    env.wire.sent.clear()
    assert _enrich(env, "member")["meta"]["from_cache"] is False
    assert _enrich(env, "member")["meta"]["from_cache"] is True
    sent = {name: sum(name in h for h in env.wire.sent) for name in ("virustotal", "abuseipdb")}
    assert sent["virustotal"] >= 1 and sent["abuseipdb"] == 1
    for name, n in sent.items():
        row = _row(env, "member", name)
        assert (row["used"], row["requests_today"], row["source"]) == (n, n, "counted")
    assert _row(env, "soc", "virustotal")["requests_today"] == 0


def test_batch_writes_once(env, monkeypatch):
    _save(env, "member", "abuseipdb", _AB)
    writes = []
    record = ProviderUsageStore.record
    monkeypatch.setattr(ProviderUsageStore, "record",
                        lambda self, *a: writes.append(a) or record(self, *a))
    iocs = [f"203.0.113.{n}" for n in range(1, 7)]
    resp = env.client.post(f"{_API}/enrich/batch", headers=_as(env, "member"), json={"iocs": iocs})
    assert resp.json()["summary"]["success"] == 6
    assert len(writes) == 1 and _row(env, "member", "abuseipdb")["requests_today"] == 6


def test_a_provider_that_sends_several_requests_is_counted_right(env):
    client = AbuseIPDBProvider(api_key=_AB)
    got = []
    client.on_sent = lambda n, reading: got.append(n)
    for _ in range(3):
        client.lookup_ip(_IOC)
    history = tuple(urllib3.util.retry.RequestHistory("GET", "/x", error, status, None) for error, status in (
        (None, 503),                                                          # answered: sent
        (urllib3.exceptions.NewConnectionError(None, "x"), None),             # refused: not sent
        (urllib3.exceptions.ProtocolError("reset"), None)))                   # cut off: sent
    env.wire.answers["api.abuseipdb.com"] = (200, _ABUSE_OK, {}, history)
    client.lookup_ip(_IOC)
    assert got == [1, 1, 1, 3]


@pytest.mark.parametrize("error, sent", [
    (requests.exceptions.ReadTimeout(), 1),
    (requests.exceptions.ConnectTimeout(), 0),
    (requests.exceptions.SSLError(), 0),
    (requests.exceptions.ConnectionError(urllib3.exceptions.NewConnectionError(None, "x")), 0),
    (requests.exceptions.ConnectionError(urllib3.exceptions.ProtocolError("reset")), 1),
])
def test_failed_requests(env, error, sent):
    _save(env, "member", "abuseipdb", _AB)
    env.wire.answers["api.abuseipdb.com"] = error
    _enrich(env, "member")
    assert _row(env, "member", "abuseipdb")["requests_today"] == sent


def test_requests_our_own_limiter_holds_back_are_not_counted(env, monkeypatch):
    monkeypatch.setattr(provider_base._default_limiter, "wait", lambda *a, **k: False)
    got = []
    client = AbuseIPDBProvider(api_key=_AB)
    client.on_sent = lambda *a: got.append(a)
    client.lookup_ip(_IOC)
    assert got == [] == env.wire.sent


def test_a_counter_failure_never_breaks_the_analysis(env, monkeypatch, caplog):
    _save(env, "member", "abuseipdb", _AB)

    def broken(self, *args):
        raise sqlite3.OperationalError("disk full " + _AB)
    monkeypatch.setattr(ProviderUsageStore, "record", broken)
    assert _enrich(env, "member")["risk"]
    assert "Provider usage not recorded" in caplog.text and _AB not in caplog.text


def test_a_failing_callback_never_breaks_the_request(env):
    client = AbuseIPDBProvider(api_key=_AB)

    def broken(*args):
        raise RuntimeError("x")
    client.on_sent = broken
    assert client.lookup_ip(_IOC).is_success()


def test_answers_after_the_flush_are_stored_on_their_own():
    stored = []
    meter = UsageMeter(lambda sent, readings: stored.append(dict(sent)))
    meter.record("otx", 2)
    meter.flush()
    meter.flush()
    meter.record("otx", 1)
    assert stored == [{"otx": 2}, {"otx": 1}]


def test_api_key_clients_are_not_metered(env):
    from ioc_enricher.web.api.provider_credentials import EnrichmentCredentials
    with EnrichmentCredentials(None, "ns").metered() as metered:
        assert metered == {}


# --- key checks ---------------------------------------------------------------------------

def test_checks_count_for_the_key_they_saved(env):
    env.app.state.provider_key_checker = check_provider_key
    _save(env, "member", "abuseipdb", _AB)
    assert _row(env, "member", "abuseipdb")["requests_today"] == 1
    _sql(env, "UPDATE provider_keys SET checked_at = 1")
    assert env.client.post(f"{_KEYS}/abuseipdb/check", headers=_as(env, "member")).status_code == 200
    assert _row(env, "member", "abuseipdb")["requests_today"] == 2
    # A refused key is stored nowhere: its request counts for no key.
    env.wire.answers["api.abuseipdb.com"] = (401, {}, {})
    resp = env.client.post(f"{_KEYS}/abuseipdb", headers=_as(env, "member"), json={"api_key": "cd" + _AB})
    assert resp.status_code == 422 and _row(env, "member", "abuseipdb")["requests_today"] == 2


def test_usage_does_not_move_to_another_key(env):
    _save(env, "member", "abuseipdb", _AB)
    old = _nonce(env, "member", "abuseipdb")
    reading = QuotaReading(1000, 10, 990, int(time.time()) + 3600)
    env.usage.record(env.ids["member"], {"abuseipdb": old}, {"abuseipdb": 5}, {"abuseipdb": reading})
    assert _row(env, "member", "abuseipdb")["used"] == 10
    _sql(env, "UPDATE provider_keys SET checked_at = 1")
    _save(env, "member", "abuseipdb", _AB)  # the same key again: kept
    assert _row(env, "member", "abuseipdb")["requests_today"] == 5
    _save(env, "member", "abuseipdb", "cd" + _AB)  # another key: gone
    row = _row(env, "member", "abuseipdb")
    assert (row["used"], row["limit"], row["requests_today"]) == (0, None, 0)
    # An analysis that began with the old key writes nothing.
    env.usage.record(env.ids["member"], {"abuseipdb": old}, {"abuseipdb": 7}, {"abuseipdb": reading})
    assert env.usage.save_quota(env.ids["member"], "abuseipdb", old, reading) is False
    assert env.usage.claim_refresh(env.ids["member"], "abuseipdb", old) is False
    assert _row(env, "member", "abuseipdb") == row
    now = _nonce(env, "member", "abuseipdb")
    env.usage.record(env.ids["member"], {"abuseipdb": now}, {"abuseipdb": 1}, {"abuseipdb": reading})
    env.client.delete(f"{_KEYS}/abuseipdb", headers=_as(env, "member"))
    assert _sql(env, "SELECT * FROM provider_usage_daily") == _sql(env, "SELECT * FROM provider_quota") == []


def test_a_save_that_loses_the_race_keeps_the_usage(env):
    _save(env, "member", "abuseipdb", _AB)
    member = env.ids["member"]
    record = env.store.list_provider_keys(member)[0]
    env.usage.record(member, {"abuseipdb": record.nonce}, {"abuseipdb": 3}, {})
    import dataclasses
    stale = dataclasses.replace(record, nonce=b"other")
    assert env.store.save_verified_provider_key(
        member, "abuseipdb", b"n" * 12, b"c", last4=None, fingerprint="f", replaces=stale) is False
    assert _row(env, "member", "abuseipdb")["requests_today"] == 3


def test_deleting_the_account_deletes_its_rows(env):
    _save(env, "member", "abuseipdb", _AB)
    env.usage.record(env.ids["member"], {"abuseipdb": _nonce(env, "member", "abuseipdb")},
                     {"abuseipdb": 3}, {"abuseipdb": QuotaReading(10, 1, 9, 5)})
    env.store.delete_user(env.ids["member"])
    assert _sql(env, "SELECT * FROM provider_usage_daily") == _sql(env, "SELECT * FROM provider_quota") == []


# --- what is shown ---------------------------------------------------------------------------

def test_list_without_keys_asks_nobody_and_shows_null(env):
    resp = env.client.get(_USAGE, headers=_as(env, "member"))
    rows = resp.json()["providers"]
    assert [r["provider"] for r in rows] == ["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"]
    for row in rows:
        assert set(row) == {"provider", "name", "key_configured", "used", "limit", "remaining", "period",
                            "resets_at", "source", "measured_at", "requests_today"}
        assert row["key_configured"] is False
        assert [row[k] for k in ("used", "limit", "remaining", "resets_at", "source", "measured_at")] == [None] * 6
    assert env.wire.sent == []


def test_counted_providers(env, monkeypatch):
    monkeypatch.setattr(env.store, "_clock", lambda: 1_798_588_800.0)  # 2026-12-30T00:00:00Z
    member = env.ids["member"]
    keys = {"virustotal": _VT, "shodan": "sh" + _VT, "otx": "ot" + _VT, "crowdsec": "cs" + _VT,
            "abuseipdb": _AB, "zerobounce": _ZB}
    for provider, key in keys.items():
        env.store.save_provider_key(member, provider, provider.encode(), b"c", last4=None, fingerprint=key)
    names = {p: p.encode() for p in keys}
    env.usage.record(member, names, dict.fromkeys(keys, 3), {})
    _sql(env, "INSERT INTO provider_usage_daily SELECT user_id, provider, '2026-12-01', 100 FROM provider_usage_daily")
    _sql(env, "INSERT INTO provider_usage_daily SELECT user_id, provider, '2026-11-30', 100 "
              "FROM provider_usage_daily WHERE day = '2026-12-01'")
    rows = {r.provider: r for r in env.usage.usage(member)}

    def shown(p):
        r = rows[p]
        when = None if r.resets_at is None else time.strftime("%Y-%m-%d", time.gmtime(r.resets_at))
        return r.used, r.limit, r.remaining, r.period, when, r.source, r.requests_today
    assert shown("virustotal") == (3, 500, 497, "day", "2026-12-31", "counted", 3)
    assert shown("crowdsec") == (103, 120, 17, "month", "2027-01-01", "counted", 3)
    for p in ("shodan", "otx", "abuseipdb"):
        assert shown(p) == (3, None, None, "day", "2026-12-31", "counted", 3)
    assert shown("zerobounce") == (None, None, None, "credits", None, None, 3)
    counts = {c.provider: (c.today, c.this_month) for c in env.usage.counts(member)}
    assert counts["otx"] == (3, 103)


# --- AbuseIPDB headers ---------------------------------------------------------------------------

def _headers(limit="1000", remaining="990", reset=None):
    headers = {"X-RateLimit-Limit": limit, "X-RateLimit-Remaining": remaining, "X-RateLimit-Reset": reset}
    return requests.structures.CaseInsensitiveDict({k: v for k, v in headers.items() if v is not None})


def test_abuseipdb_quota_comes_from_the_answer(env):
    _save(env, "member", "abuseipdb", _AB)
    reset = int(time.time()) + 5000
    env.wire.answers["api.abuseipdb.com"] = (200, _ABUSE_OK, _headers(reset=str(reset)))
    _enrich(env, "member")
    row = _row(env, "member", "abuseipdb")
    assert (row["used"], row["limit"], row["remaining"], row["source"]) == (10, 1000, 990, "provider")
    assert row["measured_at"] and row["resets_at"] == time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(reset))
    assert len(env.wire.sent) == 1  # no extra request
    _sql(env, "UPDATE provider_quota SET resets_at = 1000")  # the window ended: our count again
    assert (_row(env, "member", "abuseipdb")["source"], _row(env, "member", "abuseipdb")["limit"]) == ("counted", None)


@pytest.mark.parametrize("reset", [None, "", "abc", "-5", "12", "99999999999", "1e9"])
def test_without_a_usable_reset_it_is_the_next_midnight(env, reset):
    reading = AbuseIPDBProvider(api_key=_AB)._quota_reading(_headers(reset=reset))
    assert reading.remaining == 990 and reading.resets_at % 86_400 == 0
    assert 0 < reading.resets_at - time.time() <= 86_400


@pytest.mark.parametrize("headers", [
    {}, _headers(limit="x"), _headers(remaining=""), _headers(remaining="1001"), _headers(limit="²"),
    _headers(limit="9" * 40), None])
def test_broken_headers_do_not_break_the_analysis(env, headers):
    _save(env, "member", "abuseipdb", _AB)
    env.wire.answers["api.abuseipdb.com"] = (200, _ABUSE_OK, headers)
    dto = _enrich(env, "member")
    assert next(p for p in dto["providers"] if p["name"] == "AbuseIPDB")["status"] == "success"
    row = _row(env, "member", "abuseipdb")
    assert (row["source"], row["used"]) == ("counted", 1)


def test_late_answers_do_not_raise_the_remaining_quota(env):
    _save(env, "member", "abuseipdb", _AB)
    member, nonce = env.ids["member"], {"abuseipdb": _nonce(env, "member", "abuseipdb")}
    reset = int(time.time()) + 7200

    def note(remaining, at):
        env.usage.record(member, nonce, {}, {"abuseipdb": QuotaReading(1000, 1000 - remaining, remaining, at)})
        return _row(env, "member", "abuseipdb")["remaining"]
    assert [note(500, reset), note(600, reset), note(499, reset + 1), note(900, reset - 86_400),
            note(1000, reset + 86_400)] == [500, 500, 499, 499, 1000]


# --- refresh ---------------------------------------------------------------------------

class Quota:
    """The fake quota endpoints (``requests.get`` / ``requests.post``)."""

    def __init__(self):
        self.calls, self.status, self.error = [], 200, None
        self.vt = {"data": {"api_requests_daily": {"user": {"allowed": 500, "used": 42}}}}
        self.zb = {"Credits": "77"}

    def call(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error:
            raise self.error
        body = self.vt if "virustotal" in url else self.zb
        return SimpleNamespace(status_code=self.status, json=lambda: body)


@pytest.fixture()
def quota(env, monkeypatch):
    quota = Quota()
    monkeypatch.setattr(provider_quota.requests, "get", quota.call)
    monkeypatch.setattr(provider_quota.requests, "post", quota.call)
    _save(env, "member", "virustotal", _VT)
    _save(env, "member", "zerobounce", _ZB)
    return quota


def test_virustotal_refresh_once_in_ten_minutes(env, quota, monkeypatch):
    body = _refresh(env, "member", "virustotal").json()
    assert (body["used"], body["limit"], body["remaining"], body["source"]) == (42, 500, 458, "provider")
    assert body["refreshed"] is True and body["next_refresh_at"] and body["requests_today"] == 0
    again = _refresh(env, "member", "virustotal").json()
    assert again["refreshed"] is False and again["used"] == 42 and len(quota.calls) == 1
    (url, kwargs), = quota.calls
    assert kwargs["allow_redirects"] is False and kwargs["timeout"]
    clock = env.store._clock
    monkeypatch.setattr(env.store, "_clock", lambda: clock() + 601)
    assert _refresh(env, "member", "virustotal").json()["refreshed"] is True


def test_requests_after_a_refresh_move_the_virustotal_quota(env, quota, monkeypatch):
    member, nonce = env.ids["member"], _nonce(env, "member", "virustotal")
    measured = _refresh(env, "member", "virustotal").json()
    env.wire.sent.clear()
    _enrich(env, "member")
    sent = sum("virustotal" in host for host in env.wire.sent)
    row = _row(env, "member", "virustotal")
    assert sent >= 1 and (row["used"], row["remaining"], row["limit"]) == (42 + sent, 458 - sent, 500)
    assert (row["source"], row["measured_at"]) == ("provider", measured["measured_at"])
    _enrich(env, "member")  # from the cache: nothing sent, nothing moves
    assert _row(env, "member", "virustotal") == row

    def send(n, key=nonce):
        env.usage.record(member, {"virustotal": key}, {"virustotal": n}, {})
        now = _row(env, "member", "virustotal")
        return now["used"], now["remaining"]
    assert send(5, b"an old key") == (row["used"], row["remaining"])
    assert send(1000) == (row["used"] + 1000, 0)  # never below 0
    # A new reading replaces it all.
    clock = env.store._clock
    monkeypatch.setattr(env.store, "_clock", lambda: clock() + 601)
    quota.vt["data"]["api_requests_daily"]["user"]["used"] = 60
    fresh = _refresh(env, "member", "virustotal").json()
    assert (fresh["used"], fresh["remaining"], fresh["refreshed"]) == (60, 440, True)


def test_only_a_current_virustotal_reading_is_moved(env, quota):
    member = env.ids["member"]
    _refresh(env, "member", "virustotal")
    _save(env, "member", "abuseipdb", _AB)
    names = {p: _nonce(env, "member", p) for p in ("virustotal", "abuseipdb", "zerobounce")}
    env.usage.save_quota(member, "zerobounce", names["zerobounce"], QuotaReading(remaining=77))
    env.usage.save_quota(member, "abuseipdb", names["abuseipdb"],
                         QuotaReading(1000, 10, 990, int(time.time()) + 3600))
    _sql(env, "UPDATE provider_quota SET resets_at = 1000 WHERE provider = 'virustotal'")
    before = _sql(env, "SELECT * FROM provider_quota ORDER BY provider")
    env.usage.record(member, names, dict.fromkeys(names, 3), {})
    assert _sql(env, "SELECT * FROM provider_quota ORDER BY provider") == before
    assert (_row(env, "member", "virustotal")["used"], _row(env, "member", "virustotal")["source"]) == (3, "counted")


@pytest.mark.parametrize("change", [
    {"status": 401}, {"status": 302}, {"status": 500}, {"vt": {}}, {"vt": []}, {"vt": {"data": None}},
    {"vt": {"data": {"api_requests_daily": {"user": {"allowed": None, "used": 1}}}}},
    {"error": requests.exceptions.ConnectionError()}])
def test_virustotal_falls_back_to_our_count(env, quota, change):
    for name, value in change.items():
        setattr(quota, name, value)
    env.usage.record(env.ids["member"], {"virustotal": _nonce(env, "member", "virustotal")}, {"virustotal": 4}, {})
    resp = _refresh(env, "member", "virustotal")
    body = resp.json()
    assert resp.status_code == 200 and body["refreshed"] is False
    assert (body["used"], body["limit"], body["remaining"], body["source"]) == (4, 500, 496, "counted")
    _refresh(env, "member", "virustotal")
    assert len(quota.calls) == 1  # a failed attempt counts for the ten minutes too


def test_virustotal_group_quota(env, quota):
    quota.vt = {"data": {"api_requests_daily": {"group": {"allowed": 1000, "used": 1}}}}
    assert _refresh(env, "member", "virustotal").json()["limit"] == 1000


def test_no_free_slot_sends_nothing_and_does_not_wait(env, quota, monkeypatch):
    waits = []
    monkeypatch.setattr(provider_base._default_limiter, "wait",
                        lambda name, max_wait=None, credential=None: waits.append((name, max_wait)) or False)
    body = _refresh(env, "member", "virustotal").json()
    assert body["source"] == "counted" and quota.calls == [] and waits == [("VirusTotal", 0)]


def test_a_key_of_another_form_never_enters_the_address(env, quota):
    assert provider_quota.read_quota("virustotal", "../../x" + _VT) == "unavailable"
    assert provider_quota.read_quota("virustotal", _VT + "\n") == "unavailable"
    assert quota.calls == []


def test_zerobounce_refresh(env, quota):
    before = _row(env, "member", "zerobounce")
    assert before["remaining"] is None and before["source"] is None
    body = _refresh(env, "member", "zerobounce").json()
    assert (body["remaining"], body["used"], body["limit"], body["resets_at"]) == (77, None, None, None)
    assert (body["period"], body["source"], body["refreshed"]) == ("credits", "provider", True)
    (url, kwargs), = quota.calls
    assert _ZB not in url and kwargs["data"] == {"api_key": _ZB} and "params" not in kwargs


@pytest.mark.parametrize("change, status, problem", [
    ({"zb": {"Credits": -1}}, 422, "provider-key-invalid"),
    ({"zb": {"Credits": "-1"}}, 422, "provider-key-invalid"),
    ({"zb": {"Credits": "x"}}, 503, "provider-unreachable"),
    ({"zb": {}}, 503, "provider-unreachable"),
    ({"status": 500}, 503, "provider-unreachable"),
    ({"error": requests.exceptions.ReadTimeout()}, 503, "provider-unreachable")])
def test_zerobounce_failures(env, quota, change, status, problem):
    for name, value in change.items():
        setattr(quota, name, value)
    resp = _refresh(env, "member", "zerobounce")
    assert (resp.status_code, _err(resp)) == (status, problem) and _ZB not in resp.text
    assert _row(env, "member", "zerobounce")["remaining"] is None
    keys = {k["provider"]: k["status"] for k in
            env.client.get(_KEYS, headers=_as(env, "member")).json()["keys"]}
    assert keys["zerobounce"] == "verified"
    _refresh(env, "member", "zerobounce")
    assert len(quota.calls) == 1


def test_who_may_ask(env, quota):
    assert _refresh(env, "soc", "virustotal").status_code == 409
    for provider in ("abuseipdb", "crowdsec", "shodan", "otx", "x"):
        assert _refresh(env, "member", provider).status_code == 422
    for admin in ("boss", "root"):
        resp = _refresh(env, admin, "virustotal")
        assert (resp.status_code, _err(resp)) == (403, "admin-analysis-not-allowed")
    assert _err(env.client.get(_USAGE, headers=_as(env, "root"))) == "stored-account-required"
    assert env.client.get(_USAGE).status_code == env.client.post(f"{_USAGE}/virustotal/refresh").status_code == 401
    assert quota.calls == []


def test_refreshes_at_the_same_time_ask_once(env, quota):
    nonce = _nonce(env, "member", "virustotal")
    got, barrier = [], threading.Barrier(6)

    def claim():
        barrier.wait()
        got.append(env.usage.claim_refresh(env.ids["member"], "virustotal", nonce))
    threads = [threading.Thread(target=claim) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert got.count(True) == 1


# --- the VirusTotal key is in the address: it must show up nowhere ------------------------------

@pytest.fixture()
def local_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append(self.path)
            status, body = self.server.answer
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.seen = seen
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("case", ["ok", "error", "redirect", "not json", "refused"])
def test_the_virustotal_key_appears_nowhere(env, local_server, monkeypatch, caplog, capfd, case):
    """The real requests and urllib3, at DEBUG level, against a local server."""
    monkeypatch.undo()  # the real requests.Session again
    raw = []

    class Raw(logging.Handler):
        def emit(self, record):
            raw.append(repr(record.__dict__) + record.getMessage())
    handler = Raw(level=0)
    names = ("", "urllib3", "urllib3.connectionpool", "requests", "ioc_enricher")
    loggers = [logging.getLogger(n) for n in names]
    levels = [logger.level for logger in loggers]
    port = local_server.server_address[1]
    good = json.dumps({"data": {"api_requests_daily": {"user": {"allowed": 500, "used": 1}}}}).encode()
    local_server.answer = {"ok": (200, good), "error": (500, b"{}"), "redirect": (302, b""),
                           "not json": (200, b"<html>"), "refused": (200, good)}[case]
    url = f"http://127.0.0.1:{port}/api/v3/users/{{key}}/overall_quotas"
    if case == "refused":
        url = "http://127.0.0.1:1/api/v3/users/{key}/overall_quotas"
    old_url = provider_quota._VIRUSTOTAL_URL
    provider_quota._VIRUSTOTAL_URL = url
    key = secrets.token_hex(32)
    try:
        for logger in loggers:
            logger.setLevel(logging.DEBUG)
            logger.addHandler(handler)
        answer = provider_quota.read_quota("virustotal", key)
    finally:
        provider_quota._VIRUSTOTAL_URL = old_url
        for logger, level in zip(loggers, levels):
            logger.removeHandler(handler)
            logger.setLevel(level)
    assert answer == (QuotaReading(500, 1, 499, answer.resets_at) if case == "ok" else "unavailable")
    if case != "refused":
        assert local_server.seen == [f"/api/v3/users/{key}/overall_quotas"]  # it was really sent, once
        assert any("urllib3" in r for r in raw)  # and urllib3 did log it
    out, err = capfd.readouterr()
    for text in ("".join(raw), caplog.text, out, err, repr(answer)):
        assert key not in text and key[:16] not in text and key[-16:] not in text


def test_responses_hold_no_key(env, quota):
    texts = [env.client.get(_USAGE, headers=_as(env, "member")).text,
             _refresh(env, "member", "virustotal").text, _refresh(env, "member", "zerobounce").text,
             env.client.get(f"{_API}/admin/users/{env.ids['member']}/usage", headers=_as(env, "boss")).text]
    for text in texts:
        for key in (_VT, _ZB):
            assert key not in text and key[-4:] not in text


# --- the manager's view -----------------------------------------------------------------------------

def test_manager_sees_counts_only(env):
    _save(env, "member", "abuseipdb", _AB)
    env.usage.record(env.ids["member"], {"abuseipdb": _nonce(env, "member", "abuseipdb")}, {"abuseipdb": 9}, {})
    url = f"{_API}/admin/users/{{}}/usage"
    body = env.client.get(url.format(env.ids["member"]), headers=_as(env, "boss")).json()
    assert set(body) == {"id", "day", "providers", "ai_comments_today"} and body["ai_comments_today"] == 0
    assert {"provider": "abuseipdb", "requests_today": 9, "requests_this_month": 9} in body["providers"]
    assert len(body["providers"]) == 6
    boss = _as(env, "boss")
    assert _err(env.client.get(url.format(env.ids["boss2"]), headers=boss)) == "admin-protected"
    assert env.client.get(url.format(99999), headers=boss).status_code == 404
    for who, status in ((None, 401), ("member", 403), ("soc", 403), ("root", 403)):
        assert env.client.get(url.format(env.ids["member"]), headers=_as(env, who)).status_code == status


def test_old_rows_are_deleted(env):
    _save(env, "member", "abuseipdb", _AB)
    member = env.ids["member"]
    for age, day in ((62, "keep"), (64, "drop")):
        at = time.strftime("%Y-%m-%d", time.gmtime(time.time() - age * 86_400))
        _sql(env, "INSERT INTO provider_usage_daily VALUES (?, 'otx', ?, 1)", member, at)
    env.store.purge_expired()
    assert _sql(env, "SELECT COUNT(*) FROM provider_usage_daily") == [(1,)]
