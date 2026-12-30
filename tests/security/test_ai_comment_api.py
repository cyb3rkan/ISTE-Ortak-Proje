"""
AI comments on request: the web never calls Groq by itself, one report costs
one call, rights are daily, reserved before the call and given back once.

Real enricher, service, report store and account database; provider lookups
are fixed results and ``requests.post`` (the Groq call) is a fake transport.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
import requests

from ioc_enricher.core import analyzer as analyzer_mod
from ioc_enricher.enricher import IOCEnricher
from ioc_enricher.models.result import ProviderResult, ProviderStatus
from ioc_enricher.utils.cache import Cache
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.provider_credentials import EnrichmentCredentials, enrichment_credentials
from ioc_enricher.web.api.routers import ai_comments
from ioc_enricher.web.api.security.account_store import AuditEntry
from ioc_enricher.web.api.security.ai_usage import AiUsageStore, Reservation
from ioc_enricher.web.report_store import ReportStore
from ioc_enricher.web.service import EnrichmentService

from .test_admin_levels_api import (  # noqa: F401 (fixtures)
    _API, _API_KEY, _actions, _as, _err, _sql, build, hashes,
)

_GROQ_KEY = "gsk_" + "Zq9" * 12
_IOC = "203.0.113.7"
_REPLY = {
    "summary": "MODEL ÖZETİ", "analyst_note": "MODEL SOC NOTU", "key_findings": ["Bulgu"],
    "prioritized_recommendations": [{"action": "Logları inceleyin.", "priority": "medium", "rationale": "x"}],
    "ai_confidence": 0.5, "requires_human_review": False, "why_malicious": [],
    "why_benign": ["Güçlü benign kanıt görülmedi."],
    "weak_signals": [{"message": "MODEL ZAYIF", "signal_type": "single_source"}],
}


class Groq:
    """The fake Groq API: counts calls and answers what the test sets."""

    def __init__(self):
        self.calls, self.status, self.headers, self.error = [], 200, {}, None
        self.content = json.dumps(_REPLY)
        self.body = None  # the whole answer, or what reading it raises
        self.gate = None  # an Event the call waits for
        self.entered = threading.Event()

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        self.entered.set()
        if self.gate is not None:
            assert self.gate.wait(20)
        if self.error is not None:
            raise self.error
        body = {"choices": [{"message": {"content": self.content}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20}}

        def read():
            if isinstance(self.body, Exception):
                raise self.body
            return body if self.body is None else self.body
        return SimpleNamespace(status_code=self.status, headers=self.headers, json=read)


class Lookup:
    """Fixed provider answers in place of the aggregator."""

    def __init__(self):
        self.calls, self.fail = 0, False

    def query(self, ioc_value, ioc_type, only=None):
        self.calls += 1
        if self.fail:
            return {"VirusTotal": ProviderResult("VirusTotal", ProviderStatus.ERROR, error="HTTP 400")}
        return {
            "VirusTotal": ProviderResult("VirusTotal", ProviderStatus.SUCCESS, {
                "malicious_count": 12, "suspicious_count": 1, "harmless_count": 50,
                "undetected_count": 20, "total_engines": 83}),
            "Shodan": ProviderResult("Shodan", ProviderStatus.SUCCESS, {
                "ports": [22], "organization": "Örnek Org"}),
        }

    def slot_state(self, name):
        return 0.0, False

    def close(self, wait=False):
        pass


@pytest.fixture()
def world(build, tmp_path, monkeypatch):
    def make(ai=True, **options):
        for config in {ai_comments.Config, analyzer_mod.Config}:
            monkeypatch.setattr(config, "AI_PROVIDER", "groq" if ai else "disabled")
            monkeypatch.setattr(config, "GROQ_API_KEY", _GROQ_KEY)
            monkeypatch.setattr(config, "GROQ_BASE_URL", "https://groq.example/openai/v1")
        groq, lookup = Groq(), Lookup()
        monkeypatch.setattr(requests, "post", groq)
        env = build(**options)
        enricher = IOCEnricher(cache=Cache(cache_dir=tmp_path / "cache", enabled=True), auto_ai=False)
        assert enricher.ai.enabled is ai
        enricher._aggregator = lookup
        env.reports = ReportStore(base_dir=tmp_path / "reports")
        service = EnrichmentService(enricher=enricher, report_store=env.reports)
        env.app.dependency_overrides[get_enrichment_service] = lambda: service
        env.app.dependency_overrides[enrichment_credentials] = lambda: EnrichmentCredentials(None, "ns")
        env.groq, env.lookup, env.service, env.enricher = groq, lookup, service, enricher
        env.usage = AiUsageStore(env.store)
        return env
    return make


@pytest.fixture()
def env(world):
    return world()


def _save(env, headers, fmt="json", ioc=_IOC):
    resp = env.client.post(f"{_API}/enrich", headers=headers, json={"ioc": ioc, "save_report_format": fmt})
    assert resp.status_code == 200, resp.text
    return resp.json()


def _comment(env, headers, report_id):
    return env.client.post(f"{_API}/reports/{report_id}/ai-comment", headers=headers)


def _content(env, report_id):
    return env.reports.get_report(report_id)["content"]


def _today():
    return time.strftime("%Y-%m-%d", time.gmtime())


# --- the web does not call Groq by itself ------------------------------------------------

def test_single_and_batch_return_the_rule_based_text(env):
    soc = _as(env, "soc")
    first = _save(env, soc)
    again = _save(env, soc)  # from the cache: no automatic upgrade either
    batch = env.client.post(f"{_API}/enrich/batch", headers=soc,
                            json={"iocs": [_IOC, "203.0.113.8"]}).json()["results"]
    assert again["meta"]["from_cache"] is True
    for dto in (first, again, *batch):
        assert dto["ai_analysis"]["source"] == "deterministic" and dto["ai_analysis"]["summary"]
    assert env.groq.calls == []


def test_without_a_groq_key_the_text_is_there_too(world):
    env = world(ai=False)
    assert _save(env, _as(env, "member"))["ai_analysis"]["source"] == "deterministic"


def test_the_core_and_the_cli_still_call_it(env, tmp_path):
    cli = IOCEnricher(cache=Cache(cache_dir=tmp_path / "cli", enabled=True))
    cli._aggregator = env.lookup
    assert cli.enrich(_IOC).ai_analysis.ai_provider == "groq"
    assert len(env.groq.calls) == 1


# --- a comment ------------------------------------------------------------------------------

def test_comment_is_written_saved_and_reused(env):
    soc = _as(env, "soc")
    before = _save(env, soc)
    report_id = before["report_id"]
    saved_before, lookups = _content(env, report_id), env.lookup.calls
    resp = _comment(env, soc, report_id)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == {"report_id", "ai_analysis", "reused", "saved", "quota"}
    assert (body["report_id"], body["reused"], body["saved"]) == (report_id, False, True)
    assert body["ai_analysis"]["source"] == "ai" and body["ai_analysis"]["summary"] == "MODEL ÖZETİ"
    assert (body["quota"]["limit"], body["quota"]["used"], body["quota"]["remaining"]) == (10, 1, 9)
    assert body["quota"]["resets_at"].endswith("T00:00:00Z")
    # Only the comment changed: no provider was asked, the score is the same.
    after = _content(env, report_id)
    assert {k: v for k, v in after.items() if k != "ai_analysis"} == {
        k: v for k, v in saved_before.items() if k != "ai_analysis"}
    assert env.lookup.calls == lookups
    shown = env.client.get(f"{_API}/reports/{report_id}", headers=soc).json()["content"]
    assert shown["ai_analysis"]["summary"] == "MODEL ÖZETİ" and shown["risk"] == before["risk"]
    again = _comment(env, soc, report_id.upper()).json()
    assert again["reused"] is True and again["quota"]["used"] == 1
    assert again["ai_analysis"] == body["ai_analysis"] and len(env.groq.calls) == 1
    assert _sql(env, "SELECT * FROM ai_usage_total") == [(_today(), 1, 100, 20)]
    assert _sql(env, "SELECT * FROM ai_comment_requests") == []


def test_the_prompt_carries_the_saved_score_and_facts(env):
    soc = _as(env, "soc")
    dto = _save(env, soc)
    _comment(env, soc, dto["report_id"])
    prompt = env.groq.calls[0][1]["json"]["messages"][1]["content"]
    context = json.loads(prompt[prompt.index("{"):])
    assert (context["risk_score"], context["risk_level"]) == (dto["risk"]["score"], dto["risk"]["level"])
    assert context["score_reasons"] and context["provider_data"]["VirusTotal"]["malicious_count"] == 12
    assert context["untrusted_provider_text"] == [
        {"provider": "Shodan", "field": "organization", "text": "Örnek Org"}]


def test_a_plain_user_sees_no_soc_detail(env):
    member = _as(env, "member")
    report_id = _save(env, member)["report_id"]
    for _ in range(2):  # the written one and the saved one
        analysis = _comment(env, member, report_id).json()["ai_analysis"]
        assert analysis["summary"] == "MODEL ÖZETİ"
        assert (analysis["analyst_note"], analysis["weak_signals"], analysis["audit_trail"]) == ("", [], None)
    soc = _as(env, "soc")
    analysis = _comment(env, soc, _save(env, soc)["report_id"]).json()["ai_analysis"]
    assert analysis["analyst_note"] == "MODEL SOC NOTU" and analysis["weak_signals"]


def test_a_comment_does_not_extend_the_life_of_the_report(env):
    import os
    soc = _as(env, "soc")
    report_id = _save(env, soc)["report_id"]
    path = env.reports.base_dir / f"{report_id}.json"
    os.utime(path, (1_700_000_000, 1_700_000_000))
    assert _comment(env, soc, report_id).json()["saved"] is True
    assert int(path.stat().st_mtime) == 1_700_000_000


def test_unsaved_comment_is_still_returned(env, monkeypatch):
    soc = _as(env, "soc")
    report_id = _save(env, soc)["report_id"]
    monkeypatch.setattr(env.reports, "update_json_report", lambda *a: False)
    body = _comment(env, soc, report_id).json()
    assert body["saved"] is False and body["quota"]["used"] == 1


# --- who may ask -------------------------------------------------------------------------------

def test_only_the_owner(env):
    report_id = _save(env, _as(env, "member"))["report_id"]
    assert _comment(env, _as(env, "soc"), report_id).status_code == 404
    assert _comment(env, _as(env, "soc"), "11111111-1111-4111-8111-111111111111").status_code == 404
    assert _comment(env, _as(env, "soc"), "x").status_code == 422
    assert _comment(env, {}, report_id).status_code == 401
    for admin in ("boss", "root"):
        for resp in (_comment(env, _as(env, admin), report_id),
                     env.client.get(f"{_API}/me/ai-quota", headers=_as(env, admin))):
            assert resp.status_code == 403 and _err(resp) == "admin-analysis-not-allowed"
    assert env.groq.calls == []


def test_api_key_clients_are_refused(world):
    env = world(auth_enabled=True, api_keys=[_API_KEY])
    report_id = _save(env, {"X-API-Key": _API_KEY})["report_id"]
    assert _comment(env, {"X-API-Key": _API_KEY}, report_id).status_code == 401


def test_markdown_report(env):
    soc = _as(env, "soc")
    resp = _comment(env, soc, _save(env, soc, "markdown")["report_id"])
    assert resp.status_code == 409 and _err(resp) == "ai-report-format"


def test_report_without_provider_data(env):
    soc = _as(env, "soc")
    env.lookup.fail = True
    resp = _comment(env, soc, _save(env, soc)["report_id"])
    assert resp.status_code == 409 and _err(resp) == "ai-insufficient-data"
    assert env.groq.calls == [] and resp.json()["quota"]["used"] == 0


# --- failures ------------------------------------------------------------------------------------

_BAD = "not json"


@pytest.mark.parametrize("change, status, problem, result, tokens", [
    ({"status": 429, "headers": {"Retry-After": "17"}}, 503, "ai-provider-rate-limited", "rate_limited", 0),
    ({"status": 401}, 503, "ai-key-invalid", "key_rejected", 0),
    ({"status": 403}, 503, "ai-key-invalid", "key_rejected", 0),
    ({"status": 503}, 503, "ai-unreachable", "unreachable", 0),
    ({"status": 498}, 503, "ai-unreachable", "unreachable", 0),
    ({"error": requests.exceptions.ReadTimeout()}, 503, "ai-unreachable", "unreachable", 0),
    ({"error": requests.exceptions.ConnectionError()}, 503, "ai-unreachable", "unreachable", 0),
    ({"status": 400}, 502, "ai-answer-invalid", "bad_answer", 0),
    ({"status": 413}, 502, "ai-answer-invalid", "bad_answer", 0),
    ({"error": RuntimeError("beklenmeyen")}, 502, "ai-answer-invalid", "bad_answer", 0),
])
def test_a_failed_call_gives_the_right_back(env, caplog, change, status, problem, result, tokens):
    caplog.set_level(logging.DEBUG)
    member = _as(env, "member")
    report_id = _save(env, member)["report_id"]
    before = _content(env, report_id)
    for name, value in change.items():
        setattr(env.groq, name, value)
    resp = _comment(env, member, report_id)
    assert (resp.status_code, _err(resp)) == (status, problem)
    assert resp.json()["quota"]["remaining"] == 10
    assert resp.headers.get("Retry-After") == ("17" if result == "rate_limited" else None)
    assert len(env.groq.calls) == 1  # never repeated, not even after a 429
    assert _content(env, report_id) == before and before["ai_analysis"]["source"] == "deterministic"
    root = env.client.get(f"{_API}/admin/ai", headers=_as(env, "root")).json()
    assert root["last_call"]["result"] == result
    assert (root["today"]["comments"], root["today"]["total_tokens"]) == (0, tokens)
    assert _GROQ_KEY not in caplog.text and _GROQ_KEY not in resp.text
    # It works again as soon as the service does.
    env.groq.__init__()
    assert _comment(env, member, report_id).status_code == 200


def test_a_request_too_large_for_groq_says_so_instead_of_try_again(env, caplog):
    member = _as(env, "member")
    report_id = _save(env, member)["report_id"]
    env.groq.status = 413
    body = _comment(env, member, report_id).json()
    assert "boyutu aşıyor" in body["detail"] and "yeniden denemek sonucu değiştirmez" in body["detail"]
    assert "yeniden deneyin" not in body["detail"]
    assert "Hakkınız azalmadı" in body["detail"] and body["quota"]["used"] == 0
    assert "HTTP 413" in caplog.text and "GROQ_MAX_TOKENS" in caplog.text


@pytest.mark.parametrize("change, tokens", [
    ({"content": _BAD}, 120),                     # outside the schema
    ({"body": {"choices": []}}, 0),               # HTTP 200, no token count
    ({"body": []}, 0), ({"body": ValueError("not json")}, 0), ({"body": RecursionError()}, 0),
])
def test_an_answered_call_costs_a_right_even_if_unusable(env, change, tokens):
    env.usage.update(enabled=None, user_daily=2, server_daily=3, audit=AuditEntry("root", None, "ai-settings"))
    member = _as(env, "member")
    report_id = _save(env, member)["report_id"]
    before = _content(env, report_id)
    for name, value in change.items():
        setattr(env.groq, name, value)
    for used in (1, 2):
        resp = _comment(env, member, report_id)
        assert (resp.status_code, _err(resp)) == (502, "ai-answer-invalid")
        assert (resp.json()["quota"]["used"], resp.json()["quota"]["remaining"]) == (used, 2 - used)
        assert "haklarınızdan birini kullandı" in resp.json()["detail"]
        assert "azalmadı" not in resp.json()["detail"]
    assert _err(_comment(env, member, report_id)) == "ai-user-limit"
    assert len(env.groq.calls) == 2 and _content(env, report_id) == before
    assert _sql(env, "SELECT comments, prompt_tokens + completion_tokens FROM ai_usage_total") == [(2, 2 * tokens)]
    assert _sql(env, "SELECT * FROM ai_comment_requests") == []
    # The server's limit holds as well.
    soc = _as(env, "soc")
    assert _err(_comment(env, soc, _save(env, soc)["report_id"])) == "ai-answer-invalid"
    assert _err(_comment(env, soc, _save(env, soc)["report_id"])) == "ai-server-limit"


@pytest.mark.parametrize("where", ["parse", "mapping"])
def test_our_error_after_the_answer_costs_a_right(env, monkeypatch, where):
    from ioc_enricher.web import service as service_mod

    def broken(*args, **kwargs):
        raise RuntimeError("x")
    member = _as(env, "member")
    report_id = _save(env, member)["report_id"]
    if where == "parse":
        monkeypatch.setattr(env.enricher.ai, "_parse", broken)
    else:
        monkeypatch.setattr(service_mod, "ai_analysis_dto", broken)
    resp = _comment(env, member, report_id)
    assert _err(resp) == "ai-answer-invalid" and resp.json()["quota"]["used"] == 1
    assert env.usage.overview().prompt_tokens == 100


def test_our_error_before_the_call_costs_nothing(env, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("x")
    monkeypatch.setattr(env.enricher.ai, "_build_prompt", broken)
    member = _as(env, "member")
    resp = _comment(env, member, _save(env, member)["report_id"])
    assert _err(resp) == "ai-answer-invalid" and resp.json()["quota"]["used"] == 0
    assert "Hakkınız azalmadı" in resp.json()["detail"] and env.groq.calls == []


def test_user_limit(env):
    env.usage.update(enabled=None, user_daily=1, server_daily=None, audit=AuditEntry("root", None, "ai-settings"))
    member = _as(env, "member")
    first, second = _save(env, member)["report_id"], _save(env, member)["report_id"]
    assert _comment(env, member, first).status_code == 200
    resp = _comment(env, member, second)
    assert (resp.status_code, _err(resp)) == (429, "ai-user-limit")
    assert resp.json()["quota"] == {**resp.json()["quota"], "limit": 1, "used": 1, "remaining": 0}
    assert 0 < int(resp.headers["Retry-After"]) <= 86_400
    assert resp.json()["retry_after_seconds"] == int(resp.headers["Retry-After"])
    assert _comment(env, member, first).json()["reused"] is True  # a saved one is free
    soc = _as(env, "soc")
    assert _comment(env, soc, _save(env, soc)["report_id"]).status_code == 200


def test_server_limit_costs_no_user_right(env):
    env.usage.update(enabled=None, user_daily=1, server_daily=1, audit=AuditEntry("root", None, "ai-settings"))
    member, soc = _as(env, "member"), _as(env, "soc")
    assert _comment(env, member, _save(env, member)["report_id"]).status_code == 200
    resp = _comment(env, soc, _save(env, soc)["report_id"])
    assert (resp.status_code, _err(resp)) == (429, "ai-server-limit")
    assert resp.json()["quota"]["used"] == 0


def test_deleting_an_account_does_not_renew_the_server_limit(env):
    member = _as(env, "member")
    _comment(env, member, _save(env, member)["report_id"])
    env.store.delete_user(env.ids["member"])
    assert env.usage.overview().comments == 1
    assert _sql(env, "SELECT * FROM ai_usage") == []


@pytest.mark.parametrize("how", ["switch", "environment"])
def test_disabled(world, how):
    env = world(ai=how != "environment")
    member = _as(env, "member")
    if how == "switch":
        env.client.put(f"{_API}/admin/settings/ai", headers=_as(env, "root"), json={"enabled": False})
    resp = _comment(env, member, _save(env, member)["report_id"])
    assert (resp.status_code, _err(resp)) == (503, "ai-disabled")
    quota = env.client.get(f"{_API}/me/ai-quota", headers=member).json()
    assert quota["available"] is False and quota["quota"]["remaining"] == 10
    assert env.groq.calls == []


# --- at the same time ---------------------------------------------------------------------------

def _wait_for(condition):
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.01)


@pytest.mark.parametrize("fails", [False, True])
def test_two_requests_one_call(env, fails):
    member = _as(env, "member")
    report_id = _save(env, member)["report_id"]
    env.groq.gate = threading.Event()
    env.groq.status = 503 if fails else 200
    flights = env.app.state.ai_comment_flights
    with ThreadPoolExecutor(3) as pool:
        running = [pool.submit(_comment, env, member, report_id)]
        _wait_for(env.groq.entered.is_set)
        running += [pool.submit(_comment, env, member, report_id) for _ in range(2)]
        _wait_for(lambda: flights.waiting(report_id) == 2)
        # While all of them wait the database is free: no open transaction.
        env.store._timeout = 0.2
        env.store.record_login(env.ids["soc"])
        env.groq.gate.set()
        answers = [f.result(20) for f in running]
    assert len(env.groq.calls) == 1
    if fails:
        assert {_err(a) for a in answers} == {"ai-unreachable"}
    else:
        assert sorted(a.json()["reused"] for a in answers) == [False, True, True]
    assert env.usage.quota(env.ids["member"]).used == (0 if fails else 1)


def test_waiting_ends(env, monkeypatch):
    monkeypatch.setattr(ai_comments, "_wait_seconds", lambda: 0.05)
    member = _as(env, "member")
    report_id = _save(env, member)["report_id"]
    env.groq.gate = threading.Event()
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(_comment, env, member, report_id)
        _wait_for(env.groq.entered.is_set)
        resp = _comment(env, member, report_id)
        assert (resp.status_code, _err(resp)) == (409, "ai-in-progress")
        assert resp.headers["Retry-After"]
        env.groq.gate.set()
        assert first.result(20).status_code == 200


def test_waiting_and_sweeping_outlast_the_groq_timeout(env, monkeypatch):
    request = SimpleNamespace(app=env.app)
    for timeout in (1, 30, 300):
        monkeypatch.setattr(ai_comments.Config, "GROQ_TIMEOUT_SECONDS", timeout)
        longest = 10 + timeout
        assert longest < ai_comments._wait_seconds() <= longest + 10
        assert ai_comments.ai_usage(request)._stale_ms / 1000 >= 5 * longest


def test_another_process_holds_the_report(env):
    member = _as(env, "member")
    report_id = _save(env, member)["report_id"]
    assert isinstance(env.usage.reserve(report_id, env.ids["member"]), Reservation)
    resp = _comment(env, member, report_id)
    assert (resp.status_code, _err(resp)) == (409, "ai-in-progress") and env.groq.calls == []


def test_the_last_right_is_given_once(env):
    env.usage.update(enabled=None, user_daily=1, server_daily=None, audit=AuditEntry("root", None, "ai-settings"))
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda i: env.usage.reserve(f"r{i}", env.ids["member"]), range(8)))
    assert sum(isinstance(r, Reservation) for r in got) == 1 and got.count("user_limit") == 7


# --- days, refunds, abandoned requests ------------------------------------------------------------

@pytest.fixture()
def clocked(env, monkeypatch):
    now = [1_800_000_000 // 86_400 * 86_400 + 86_400 - 5.0]  # five seconds to midnight
    monkeypatch.setattr(env.store, "_clock", lambda: now[0])
    env.now = now
    return env


def test_a_refund_goes_to_the_day_of_the_reservation_once(clocked):
    env, member = clocked, clocked.ids["member"]
    late = env.usage.reserve("a", member)
    env.now[0] += 10  # past midnight
    assert env.usage.quota(member).used == 0
    assert isinstance(env.usage.reserve("b", member), Reservation)
    for _ in range(3):
        env.usage.finish(late, "unreachable")
    rows = dict(_sql(env, "SELECT day, comments FROM ai_usage"))
    assert [rows[d] for d in sorted(rows)] == [0, 1]
    total = dict(_sql(env, "SELECT day, comments FROM ai_usage_total"))
    assert [total[d] for d in sorted(total)] == [0, 1]


def test_an_old_refund_does_not_touch_a_later_request_for_the_same_report(clocked):
    env, member = clocked, clocked.ids["member"]
    first = env.usage.reserve("a", member)
    env.usage.finish(first, "unreachable")
    env.now[0] += 0.5
    assert isinstance(env.usage.reserve("a", member), Reservation)
    env.usage.finish(first, "unreachable")
    assert env.usage.quota(member).used == 1
    assert env.usage.reserve("a", member) == "in_progress"


def test_abandoned_requests_are_given_back_and_running_ones_are_not(clocked):
    env, member = clocked, clocked.ids["member"]
    left = env.usage.reserve("a", member)
    env.now[0] += 899
    assert env.usage.reserve("a", member) == "in_progress"
    env.now[0] += 2
    again = env.usage.reserve("a", member)
    assert isinstance(again, Reservation)
    assert [c for (c,) in _sql(env, "SELECT comments FROM ai_usage ORDER BY day")] == [0, 1]
    env.usage.finish(left, "ok", prompt_tokens=5)  # came back after all: no second refund
    env.usage.finish(left, "unreachable")
    assert env.usage.quota(member).used == 1


def test_old_daily_rows_are_deleted(clocked):
    env = clocked
    env.usage.finish(env.usage.reserve("a", env.ids["member"]), "ok")
    env.now[0] += 62 * 86_400
    env.store.purge_expired()
    assert _sql(env, "SELECT COUNT(*) FROM ai_usage") == [(1,)]
    env.now[0] += 86_400
    env.store.purge_expired()
    assert _sql(env, "SELECT COUNT(*) FROM ai_usage") == _sql(env, "SELECT COUNT(*) FROM ai_usage_total") == [(0,)]


# --- the system administrator's page ------------------------------------------------------------------

def test_status_and_settings(env, caplog):
    caplog.set_level(logging.DEBUG)
    root = _as(env, "root")
    url, put = f"{_API}/admin/ai", f"{_API}/admin/settings/ai"
    body = env.client.get(url, headers=root).json()
    assert set(body) == {"key_configured", "enabled", "available", "model", "last_call", "today",
                         "limits", "resets_at"}
    assert (body["key_configured"], body["enabled"], body["available"]) == (True, True, True)
    assert body["last_call"] is None and body["limits"] == {"user_daily": 10, "server_daily": 40}
    assert body["today"] == {"comments": 0, "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    changed = env.client.put(put, headers=root, json={"enabled": False, "user_daily_limit": 3}).json()
    assert changed["enabled"] is False and changed["available"] is False
    assert changed["limits"] == {"user_daily": 3, "server_daily": 40}
    assert env.client.put(put, headers=root, json={"enabled": False}).status_code == 200  # no change
    (entry,) = env.store.list_audit()[0]
    assert (entry.action, entry.detail) == ("ai-settings", "enabled=on->off user=10->3")
    for path in ("/providers", "/admin/system"):
        assert env.client.get(_API + path, headers=root).json()["ai_enabled"] is False
    everything = json.dumps([body, changed, entry.detail]) + caplog.text
    assert _GROQ_KEY not in everything and _GROQ_KEY[-4:] not in json.dumps([body, changed])
    assert env.groq.calls == []


@pytest.mark.parametrize("body", [
    {"user_daily_limit": 0}, {"user_daily_limit": 101}, {"server_daily_limit": 0},
    {"server_daily_limit": 1001}, {"user_daily_limit": 41}, {"server_daily_limit": 9},
    {"enabled": "evet"}, {"user_daily_limit": True}, {"user_daily_limit": 1.5}, {"extra": 1},
])
def test_bad_settings_are_422(env, body):
    resp = env.client.put(f"{_API}/admin/settings/ai", headers=_as(env, "root"), json=body)
    assert resp.status_code == 422 and _actions(env) == []


@pytest.mark.parametrize("who, status, problem", [
    (None, 401, None), ("member", 403, None), ("soc", 403, None), ("boss", 403, "system-admin-required")])
def test_only_the_system_admin(env, who, status, problem):
    headers = _as(env, who)
    for resp in (env.client.get(f"{_API}/admin/ai", headers=headers),
                 env.client.put(f"{_API}/admin/settings/ai", headers=headers, json={"enabled": False})):
        assert resp.status_code == status and (problem is None or _err(resp) == problem)
    assert env.usage.settings().enabled is True


def test_requests_are_limited_per_minute(world):
    env = world(rate_limit_enabled=True)
    statuses = [_comment(env, {}, "11111111-1111-4111-8111-111111111111").status_code for _ in range(6)]
    assert statuses == [401] * 5 + [429]


def test_the_account_limit_holds_from_any_address(world):
    from fastapi.testclient import TestClient
    env = world(rate_limit_enabled=True)
    member, soc = _as(env, "member"), _as(env, "soc")
    report_id = _save(env, member)["report_id"]
    others = _save(env, soc)["report_id"]

    def ask(address, headers, report):
        client = TestClient(env.app, client=(address, 5000), raise_server_exceptions=False)
        return client.post(f"{_API}/reports/{report}/ai-comment", headers=headers)
    answers = [ask(f"198.51.100.{n}", member, report_id) for n in range(1, 6)]
    assert [a.status_code for a in answers] == [200] * 5
    assert [a.json()["reused"] for a in answers] == [False] + [True] * 4
    assert answers[-1].json()["quota"]["used"] == 1  # reading a saved comment costs no right
    # Another address and a new session: still the same account.
    refused = ask("198.51.100.6", _as(env, "member"), report_id)
    assert (refused.status_code, _err(refused)) == (429, "rate-limit") and refused.headers["Retry-After"]
    assert ask("198.51.100.7", soc, others).status_code == 200  # other accounts are not held back
    assert len(env.groq.calls) == 2
