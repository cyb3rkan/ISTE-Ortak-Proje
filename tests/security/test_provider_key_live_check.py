"""
Saving a provider key tries it first; the live check itself
(docs/tr/security/accounts-api-contract.md). No provider is contacted: the
checker, or the HTTP call below it, is replaced.

* Only an accepted key is stored; otherwise the key stored before stays.
* A check ends in time, and one that ends later changes nothing.
* A result is written only for the key that was tried.
* A key verified within five minutes is not tried again.
* Neither responses nor logs carry any part of the key, a URL or a body.
"""
from __future__ import annotations

import logging
import re
import secrets
import socket
import ssl
import threading
import time
from types import SimpleNamespace
from typing import Dict, List, Tuple

import pytest
import requests
import urllib3
from fastapi.testclient import TestClient

from ioc_enricher.models.result import ProviderResult, ProviderStatus
from ioc_enricher.providers.base import network_failure_kind
from ioc_enricher.utils import rate_limiter
from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.security import provider_key_check as check_mod
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.api.security.provider_key_vault import generate_key
from ioc_enricher.web.settings import WebSettings

from ..conftest import set_stored_key

_PASSWORD = "Correct-Horse-Battery-9"
_AUTH = "/api/v1/auth"
_KEYS = "/api/v1/me/provider-keys"
# Fixed fakes without digits or the letters a-f: a random hex key now and then
# shares four characters with the (hex) request id of a response.
_OLD = "ZQXJKVWZ" + "QJXVZKWQ" * 6 + "XZVQJ"
_NEW = "HWYQMXGK" + "YWHXQGMK" * 6 + "GQYMH"


class _Mailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, body))


class _Checker:
    """Answers *status*; *during* runs while the "request" is under way."""

    def __init__(self, status="verified", during=None) -> None:
        self.status, self.during, self.calls = status, during, []

    def __call__(self, provider: str, api_key: str) -> str:
        self.calls.append((provider, api_key))
        if self.during:
            self.during()
        return self.status


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password("AdminStrongPass123")


def _build(tmp_path, admin_hash, **overrides):
    values = dict(
        user_auth_enabled=True, jwt_secret_key=secrets.token_hex(32),
        bootstrap_admin_username="admin", bootstrap_admin_password_hash=admin_hash,
        registration_enabled=True, accounts_db_path=str(tmp_path / "accounts.db"),
        provider_key_encryption_key=generate_key(), rate_limit_enabled=False,
    )
    values.update(overrides)
    app = create_app(WebSettings(**values))
    app.state.mailer = _Mailer()
    app.state.provider_key_checker = _Checker()
    return TestClient(app, raise_server_exceptions=False), app


@pytest.fixture()
def env(tmp_path, admin_hash):
    client, app = _build(tmp_path, admin_hash)
    return client, app, _user(client, app)


def _user(client, app, username="ayse") -> Dict[str, str]:
    email = f"{username}@example.com"
    client.post(f"{_AUTH}/register", json={"username": username, "email": email, "password": _PASSWORD})
    body = [m for m in app.state.mailer.sent if m[0] == email][-1][1]
    code = re.search(r"\b(\d{8})\b", body).group(1)
    client.post(f"{_AUTH}/verify-email", json={"email": email, "code": code})
    token = client.post(f"{_AUTH}/login", json={"username": username, "password": _PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _save(client, headers, key, provider="virustotal"):
    return client.post(f"{_KEYS}/{provider}", json={"api_key": key}, headers=headers)


def _check(client, headers, provider="virustotal"):
    return client.post(f"{_KEYS}/{provider}/check", headers=headers)


def _entry(client, headers, provider="virustotal") -> dict:
    keys = client.get(_KEYS, headers=headers).json()["keys"]
    return {k["provider"]: k for k in keys}[provider]


def _stored(app, provider="virustotal") -> List[tuple]:
    """Every stored key of *provider*: (plaintext, status, checked_at)."""
    rows = app.state.account_store._run(lambda conn: conn.execute(
        "SELECT user_id, nonce, ciphertext, status, checked_at FROM provider_keys "
        "WHERE provider = ?", (provider,)).fetchall())
    vault = app.state.provider_key_vault
    return [(vault.decrypt(u, provider, bytes(n), bytes(c)), s, at) for u, n, c, s, at in rows]


def _code(resp) -> str:
    return resp.json()["type"].rsplit("/", 1)[-1]


def _assert_no_part_of(key: str, text: str) -> None:
    """No run of 4 or more characters of *key* (``last4`` included)."""
    found = [key[i:i + 4] for i in range(len(key) - 3) if key[i:i + 4] in text]
    assert not found


# --- saving ---------------------------------------------------------------------------

def test_an_accepted_key_is_stored_as_verified(env):
    client, app, headers = env
    resp = _save(client, headers, _NEW)
    assert resp.status_code == 200
    assert resp.json()["status"] == "verified" and resp.json()["checked_at"]
    assert app.state.provider_key_checker.calls == [("virustotal", _NEW)]


_FAILURES = [
    ("invalid", 422, "provider-key-invalid"),
    ("permission_denied", 422, "provider-key-permission-denied"),
    ("rate_limited", 503, "provider-key-rate-limited"),
    ("provider_unreachable", 503, "provider-unreachable"),
    ("unexpected_error", 502, "provider-error"),
    ("not_sent", 503, "provider-key-check-busy"),
]


@pytest.mark.parametrize("status,http,code", _FAILURES)
def test_a_key_that_is_not_accepted_is_not_stored(env, caplog, status, http, code):
    client, app, headers = env
    caplog.set_level(logging.DEBUG)
    app.state.provider_key_checker = _Checker(status)
    resp = _save(client, headers, _NEW)
    assert (resp.status_code, _code(resp)) == (http, code)
    assert _stored(app) == []
    _assert_no_part_of(_NEW, resp.text)
    assert _NEW not in caplog.text


@pytest.mark.parametrize("status,http,code", _FAILURES)
def test_the_key_stored_before_stays(env, status, http, code):
    client, app, headers = env
    assert _save(client, headers, _OLD).status_code == 200
    before = _stored(app)
    app.state.provider_key_checker = _Checker(status)
    resp = _save(client, headers, _NEW)
    assert (resp.status_code, _code(resp)) == (http, code)
    assert _stored(app) == before and before[0][:2] == (_OLD, "verified")
    _assert_no_part_of(_NEW, resp.text)
    _assert_no_part_of(_OLD, resp.text)


def test_our_own_limit_is_not_reported_as_the_providers(env):
    client, app, headers = env
    app.state.provider_key_checker = _Checker("not_sent")
    detail = _save(client, headers, _NEW).json()["detail"]
    assert "limiti dolu" not in detail and "Biraz sonra" in detail


def test_a_key_in_use_elsewhere_costs_no_request(env):
    client, app, headers = env
    assert _save(client, headers, _OLD).status_code == 200
    other = _user(client, app, "mehmet")
    app.state.provider_key_checker = checker = _Checker()
    resp = _save(client, other, _OLD)
    assert (resp.status_code, _code(resp)) == (409, "provider-key-in-use")
    assert checker.calls == []


def test_a_key_saved_elsewhere_during_the_check_is_refused(env):
    client, app, headers = env
    other = _user(client, app, "mehmet")

    def meanwhile():
        app.state.provider_key_checker = _Checker()
        assert _save(client, other, _NEW).status_code == 200

    app.state.provider_key_checker = _Checker(during=meanwhile)
    resp = _save(client, headers, _NEW)
    assert (resp.status_code, _code(resp)) == (409, "provider-key-in-use")
    assert len(_stored(app)) == 1


@pytest.mark.parametrize("had_key", [True, False])
def test_a_key_changed_during_the_check_wins(env, had_key):
    client, app, headers = env
    if had_key:
        _save(client, headers, _OLD)
    third = "thr" + secrets.token_hex(30)

    def meanwhile():
        app.state.provider_key_checker = _Checker()
        assert _save(client, headers, third).status_code == 200

    app.state.provider_key_checker = _Checker(during=meanwhile)
    resp = _save(client, headers, _NEW)
    assert (resp.status_code, _code(resp)) == (409, "provider-key-changed")
    assert [row[0] for row in _stored(app)] == [third]


def test_a_key_deleted_during_the_check_is_not_brought_back(env):
    client, app, headers = env
    _save(client, headers, _OLD)
    app.state.provider_key_checker = _Checker(
        during=lambda: client.delete(f"{_KEYS}/virustotal", headers=headers))
    assert _code(_save(client, headers, _NEW)) == "provider-key-changed"
    assert _stored(app) == []


# --- reuse of a fresh result ------------------------------------------------------------

def test_the_check_after_saving_costs_no_second_request(env):
    client, app, headers = env
    _save(client, headers, _NEW, "crowdsec")
    checked = _check(client, headers, "crowdsec")
    assert checked.status_code == 200 and checked.json()["status"] == "verified"
    assert _save(client, headers, _NEW, "crowdsec").status_code == 200
    assert len(app.state.provider_key_checker.calls) == 1


@pytest.mark.parametrize("minutes,calls", [(4, 0), (6, 1)])
def test_a_verified_key_is_tried_again_after_five_minutes(env, minutes, calls):
    client, app, headers = env
    _save(client, headers, _NEW)
    for action in (lambda: _check(client, headers), lambda: _save(client, headers, _NEW)):
        set_stored_key(app, "virustotal", "verified", minutes_ago=minutes)
        app.state.provider_key_checker = checker = _Checker()
        assert action().status_code == 200
        assert len(checker.calls) == calls


@pytest.mark.parametrize("status", ["invalid", "rate_limited", "provider_unreachable"])
def test_only_a_verified_result_is_reused(env, status):
    client, app, headers = env
    _save(client, headers, _NEW)
    set_stored_key(app, "virustotal", status, minutes_ago=0)
    app.state.provider_key_checker = checker = _Checker()
    assert _check(client, headers).json()["status"] == "verified"
    assert len(checker.calls) == 1


# --- /check -----------------------------------------------------------------------------

def test_a_key_saved_before_this_rule_can_be_verified(env):
    client, app, headers = env
    _save(client, headers, _OLD)
    set_stored_key(app, "virustotal", "saved_unverified")
    app.state.provider_key_checker = checker = _Checker()
    assert _check(client, headers).json()["status"] == "verified"
    assert checker.calls == [("virustotal", _OLD)]


@pytest.mark.parametrize("status", ["invalid", "verified"])
def test_the_result_of_a_replaced_key_is_discarded(env, status):
    client, app, headers = env
    _save(client, headers, _OLD)
    set_stored_key(app, "virustotal", "saved_unverified")

    def meanwhile():
        app.state.provider_key_checker = _Checker()
        _save(client, headers, _NEW)
        set_stored_key(app, "virustotal", "rate_limited", minutes_ago=9)

    app.state.provider_key_checker = _Checker(status, during=meanwhile)
    resp = _check(client, headers)
    assert resp.status_code == 200 and resp.json()["status"] == "rate_limited"
    assert [row[:2] for row in _stored(app)] == [(_NEW, "rate_limited")]


def test_a_key_deleted_during_its_check_is_reported_as_gone(env):
    client, app, headers = env
    _save(client, headers, _OLD)
    set_stored_key(app, "virustotal", "saved_unverified")
    app.state.provider_key_checker = _Checker(
        during=lambda: client.delete(f"{_KEYS}/virustotal", headers=headers))
    resp = _check(client, headers)
    assert (resp.status_code, _code(resp)) == (409, "provider-key-not-configured")


@pytest.mark.parametrize("before", ["verified", "saved_unverified"])
def test_a_check_that_was_not_sent_changes_nothing(env, before):
    client, app, headers = env
    _save(client, headers, _OLD)
    set_stored_key(app, "virustotal", before)
    stored = _stored(app)
    app.state.provider_key_checker = _Checker("not_sent")
    resp = _check(client, headers)
    assert (resp.status_code, _code(resp)) == (503, "provider-key-check-busy")
    _assert_no_part_of(_OLD, resp.text)
    assert _stored(app) == stored


# --- limit per account --------------------------------------------------------------------

def test_live_checks_are_limited_per_account(tmp_path, admin_hash):
    client, app = _build(
        tmp_path, admin_hash, rate_limit_enabled=True, provider_key_rate_limit_per_minute=3)
    headers, other = _user(client, app), _user(client, app, "mehmet")
    # Only the account limit is under test: the client limit is out of the way.
    app.state.rate_limiter.configure("provider_keys", 1000)
    app.state.provider_key_checker = checker = _Checker("invalid")
    assert [_save(client, headers, _NEW).status_code for _ in range(3)] == [422] * 3
    resp = _save(client, headers, _NEW)
    assert (resp.status_code, _code(resp)) == (429, "rate-limit")
    assert int(resp.headers["Retry-After"]) > 0
    assert len(checker.calls) == 3
    assert _save(client, other, _NEW).status_code == 422  # another account is not affected


def test_reused_results_do_not_count_and_check_shares_the_limit(tmp_path, admin_hash):
    client, app = _build(
        tmp_path, admin_hash, rate_limit_enabled=True, provider_key_rate_limit_per_minute=2)
    headers = _user(client, app)
    app.state.rate_limiter.configure("provider_keys", 1000)
    assert _save(client, headers, _NEW).status_code == 200
    assert [_check(client, headers).status_code for _ in range(5)] == [200] * 5
    set_stored_key(app, "virustotal", "saved_unverified")
    assert _check(client, headers).status_code == 200
    set_stored_key(app, "virustotal", "saved_unverified")
    assert _check(client, headers).status_code == 429


# --- the live check itself ------------------------------------------------------------------

@pytest.fixture()
def http(monkeypatch):
    """Replace the HTTP call of every provider; a fresh limiter per test."""
    calls: List[dict] = []
    state = SimpleNamespace(calls=calls, answer=None, limiter=None)
    state.limiter = rate_limiter.RateLimiter({}, max_wait=20.0)
    monkeypatch.setattr("ioc_enricher.providers.base._default_limiter", state.limiter)

    def request(self, method, url, **kwargs):
        calls.append({"url": url, "retries": self.get_adapter(url).max_retries.total, **kwargs})
        if isinstance(state.answer, BaseException):
            raise state.answer
        return state.answer

    monkeypatch.setattr(requests.Session, "request", request)
    return state


def _answer(code: int, body: str = "{}") -> requests.Response:
    resp = requests.Response()
    resp.status_code, resp._content = code, body.encode()
    return resp


def _wrapped(cause: Exception, url="/shodan/host/8.8.8.8?key=" + _NEW):
    """As requests raises it: the cause below MaxRetryError, the URL in the text."""
    return requests.exceptions.ConnectionError(urllib3.exceptions.MaxRetryError(None, url, cause))


_NETWORK = [
    (requests.exceptions.ReadTimeout("t"), "timeout"),
    (_wrapped(urllib3.exceptions.ReadTimeoutError(None, "/", "t")), "timeout"),
    (_wrapped(urllib3.exceptions.NameResolutionError("h", None, socket.gaierror(1, "x"))), "dns"),
    (requests.exceptions.SSLError(urllib3.exceptions.MaxRetryError(None, "/", ssl.SSLError("bad"))), "tls"),
    (requests.exceptions.ProxyError("p"), "proxy"),
    (_wrapped(urllib3.exceptions.NewConnectionError(None, "refused")), "connection"),
    (requests.exceptions.ConnectionError("reset"), "connection"),
]


@pytest.mark.parametrize("error,kind", _NETWORK)
def test_network_failures_are_told_apart(error, kind):
    assert network_failure_kind(error) == kind


def _logged(caplog) -> str:
    return " ".join(r.getMessage() for r in caplog.records if "provider-key-check-failed" in r.getMessage())


@pytest.mark.parametrize("error,kind", _NETWORK)
def test_the_kind_is_logged_without_key_or_url(http, caplog, error, kind):
    caplog.set_level(logging.DEBUG)
    http.answer = error
    assert check_mod.check_provider_key("shodan", _NEW) == "provider_unreachable"
    assert f"provider=shodan failure={kind} " in _logged(caplog)
    assert _NEW not in caplog.text and "http" not in _logged(caplog) and "/shodan" not in caplog.text


@pytest.mark.parametrize("code,expected", [
    (400, "unexpected_error"), (401, "invalid"), (403, "permission_denied"),
    (429, "rate_limited"), (500, "unexpected_error"), (503, "unexpected_error"),
])
def test_an_answer_is_not_a_connection_failure(http, caplog, code, expected):
    caplog.set_level(logging.DEBUG)
    http.answer = _answer(code, '{"error": "SECRET-BODY"}')
    assert check_mod.check_provider_key("virustotal", _NEW) == expected
    assert f"failure=http_{code} " in _logged(caplog)
    assert "SECRET-BODY" not in caplog.text and _NEW not in caplog.text


@pytest.mark.parametrize("provider", sorted(check_mod._PROBES))
def test_a_check_is_one_request_without_retries(http, provider):
    http.answer = _answer(503)
    check_mod.check_provider_key(provider, _NEW)
    (call,) = http.calls
    assert call["retries"] == 0
    assert max(call["timeout"]) <= check_mod.CHECK_TIMEOUT_SECONDS < 15


def test_otx_is_asked_about_the_key(http):
    http.answer = _answer(200, '{"username": "someone"}')
    assert check_mod.check_provider_key("otx", _NEW) == "verified"
    assert http.calls[0]["url"] == "https://otx.alienvault.com/api/v1/users/me"
    for code, expected in ((403, "invalid"), (404, "unexpected_error")):
        http.answer = _answer(code)
        assert check_mod.check_provider_key("otx", _NEW) == expected


def test_a_full_slot_of_our_own_limiter_is_not_sent(monkeypatch, http, caplog):
    monkeypatch.setattr(rate_limiter.RateLimiter, "wait", lambda *a, **k: k["max_wait"] > 3.0)
    caplog.set_level(logging.DEBUG)
    http.answer = _answer(200)
    assert check_mod.check_provider_key("virustotal", _NEW) == check_mod.NOT_SENT
    assert http.calls == [] and "failure=own_rate_limit " in _logged(caplog)


# --- time limit ------------------------------------------------------------------------------

def test_a_check_that_ends_too_late_saves_nothing(env, monkeypatch, caplog):
    client, app, headers = env
    _save(client, headers, _OLD)
    before = _stored(app)
    release, done = threading.Event(), threading.Event()

    class Slow:
        last_outcome = "http_200"

        def __init__(self, **_kwargs) -> None:
            pass

        def lookup_ip(self, _ip):
            release.wait(20)
            done.set()
            return ProviderResult("VirusTotal", ProviderStatus.SUCCESS, {})

    monkeypatch.setitem(check_mod._PROBES, "virustotal", (Slow, "lookup_ip", "8.8.8.8"))
    monkeypatch.setattr(check_mod, "CHECK_TIMEOUT_SECONDS", 0.3)
    app.state.provider_key_checker = check_mod.check_provider_key
    caplog.set_level(logging.DEBUG)
    start = time.monotonic()
    resp = _save(client, headers, _NEW)
    assert time.monotonic() - start < 10  # far less than the probe would take
    assert (resp.status_code, _code(resp)) == (503, "provider-unreachable")
    assert "failure=timeout " in _logged(caplog)

    # Now the provider accepts the key, with nobody waiting any more.
    release.set()
    assert done.wait(5)
    for thread in threading.enumerate():
        if thread.name == "provider-key-check-virustotal":
            thread.join(5)
    assert _stored(app) == before
    assert _entry(client, headers)["last4"] == _OLD[-4:]
