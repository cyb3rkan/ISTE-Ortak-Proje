"""
Users' own provider API keys — ``/me/provider-keys`` and their use in
enrichment (docs/tr/security/accounts-api-contract.md).

* Only a signed-in, stored account manages keys, and only its own.
* A raw key is accepted once and never returned, logged or stored in clear;
  responses carry status and (for long keys) the last 4 characters.
* "verified" comes only from a real provider check (here an injected fake).
* Without an encryption key the feature is off (503) — nothing is stored.
* Enrichment for that user passes the decrypted *verified* keys and a
  per-user cache namespace; API-key callers get neither (server keys). A
  user without a verified key is refused (see test_provider_key_gate.py).
"""
from __future__ import annotations

import logging
import re
import secrets
import sqlite3
from typing import Dict, List, Tuple

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.api.security.provider_key_vault import generate_key
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService, set_stored_key

_JWT_SECRET = secrets.token_hex(32)
_ADMIN_PASS = "AdminStrongPass123"
_PASSWORD = "Correct-Horse-Battery-9"
_VT_KEY = "vt" + secrets.token_hex(30)
_API_KEY = "api-" + secrets.token_urlsafe(32)
_AUTH = "/api/v1/auth"
_KEYS = "/api/v1/me/provider-keys"


class FakeMailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


class FakeChecker:
    def __init__(self, status: str = "verified") -> None:
        self.status = status
        self.calls: List[Tuple[str, str]] = []

    def __call__(self, provider: str, api_key: str) -> str:
        self.calls.append((provider, api_key))
        return self.status


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_ADMIN_PASS)


def _build(tmp_path, admin_hash, *, encryption_key=None, with_key=True):
    settings = WebSettings(
        user_auth_enabled=True,
        auth_enabled=True,
        api_keys=[_API_KEY],
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username="admin",
        bootstrap_admin_password_hash=admin_hash,
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        provider_key_encryption_key=(encryption_key or generate_key()) if with_key else None,
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    fake = FakeService()
    app.dependency_overrides[get_enrichment_service] = lambda: fake
    app.state.mailer = FakeMailer()
    app.state.provider_key_checker = FakeChecker()
    return TestClient(app, raise_server_exceptions=False), app, fake


@pytest.fixture()
def env(tmp_path, admin_hash):
    return _build(tmp_path, admin_hash)


def _err(resp) -> str:
    return resp.json()["type"].rsplit("/", 1)[-1]


def _user(client, app, username="ayse") -> Dict[str, str]:
    email = f"{username}@example.com"
    client.post(f"{_AUTH}/register", json={"username": username, "email": email, "password": _PASSWORD})
    body = [m for m in app.state.mailer.sent if m[0] == email][-1][2]
    code = re.search(r"\b(\d{8})\b", body).group(1)
    client.post(f"{_AUTH}/verify-email", json={"email": email, "code": code})
    token = client.post(f"{_AUTH}/login", json={"username": username, "password": _PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _by_provider(resp) -> Dict[str, dict]:
    return {k["provider"]: k for k in resp.json()["keys"]}


# --- access -------------------------------------------------------------------------

def test_requires_a_signed_in_user(env):
    client, _, _ = env
    assert client.get(_KEYS).status_code == 401
    # An API key is a server credential, not a person with own keys.
    assert client.get(_KEYS, headers={"X-API-Key": _API_KEY}).status_code == 401


def test_bootstrap_admin_has_no_stored_account(env):
    client, _, _ = env
    token = client.post(f"{_AUTH}/login", json={"username": "admin", "password": _ADMIN_PASS}).json()["access_token"]
    resp = client.get(_KEYS, headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 403
    assert _err(resp) == "stored-account-required"


# --- listing / saving ---------------------------------------------------------------

def test_list_starts_empty_for_every_provider(env):
    client, app, _ = env
    resp = client.get(_KEYS, headers=_user(client, app))
    assert resp.status_code == 200
    body = resp.json()
    assert body["encryption_configured"] is True
    keys = _by_provider(resp)
    assert set(keys) == {"virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"}
    assert all(k["status"] == "not_configured" and k["last4"] is None for k in keys.values())
    assert keys["virustotal"]["name"] == "VirusTotal"
    assert isinstance(keys["virustotal"]["server_key_configured"], bool)


def test_save_returns_metadata_never_the_key(env, caplog):
    client, app, _ = env
    headers = _user(client, app)
    caplog.set_level(logging.DEBUG)
    resp = client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "verified"
    assert body["last4"] == _VT_KEY[-4:]
    assert _VT_KEY not in resp.text
    listed = client.get(_KEYS, headers=headers)
    assert _VT_KEY not in listed.text
    assert _by_provider(listed)["virustotal"]["status"] == "verified"
    assert _VT_KEY not in caplog.text


def test_key_is_encrypted_at_rest(env, tmp_path):
    client, app, _ = env
    client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=_user(client, app))
    raw = (tmp_path / "accounts.db").read_bytes()
    assert _VT_KEY.encode() not in raw
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        (ciphertext,) = conn.execute("SELECT ciphertext FROM provider_keys").fetchone()
    finally:
        conn.close()
    assert _VT_KEY.encode() not in bytes(ciphertext)


def test_short_key_has_no_last4(env):
    client, app, _ = env
    resp = client.post(f"{_KEYS}/otx", json={"api_key": "abcdef123456"}, headers=_user(client, app))
    assert resp.status_code == 200 and resp.json()["last4"] is None


@pytest.mark.parametrize("bad", ["", "k3y-1", "has space inside-1234", "tab\there-12345678", "x" * 257, "ünicode-key-123456"])
def test_invalid_key_format_is_422(env, bad):
    client, app, _ = env
    resp = client.post(f"{_KEYS}/virustotal", json={"api_key": bad}, headers=_user(client, app))
    assert resp.status_code == 422
    if bad:
        assert bad not in resp.text


def test_unknown_provider_is_422(env):
    client, app, _ = env
    resp = client.post(f"{_KEYS}/evilcorp", json={"api_key": _VT_KEY}, headers=_user(client, app))
    assert resp.status_code == 422


def test_without_encryption_key_nothing_is_stored(tmp_path, admin_hash):
    client, app, _ = _build(tmp_path, admin_hash, with_key=False)
    headers = _user(client, app)
    assert client.get(_KEYS, headers=headers).json()["encryption_configured"] is False
    resp = client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=headers)
    assert resp.status_code == 503
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        assert conn.execute("SELECT COUNT(*) FROM provider_keys").fetchone()[0] == 0
    finally:
        conn.close()


def test_users_see_only_their_own_keys(env):
    client, app, _ = env
    a = _user(client, app, "ayse")
    b = _user(client, app, "mehmet")
    client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=a)
    assert _by_provider(client.get(_KEYS, headers=b))["virustotal"]["status"] == "not_configured"
    # B deleting "its" key does not touch A's.
    client.delete(f"{_KEYS}/virustotal", headers=b)
    assert _by_provider(client.get(_KEYS, headers=a))["virustotal"]["status"] == "verified"


# --- check / delete -------------------------------------------------------------------

@pytest.mark.parametrize("outcome", ["verified", "invalid", "permission_denied", "rate_limited", "provider_unreachable"])
def test_check_reports_the_real_provider_outcome(env, outcome):
    client, app, _ = env
    headers = _user(client, app)
    client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=headers)
    set_stored_key(app, "virustotal", "saved_unverified")  # saved by an earlier version
    app.state.provider_key_checker = FakeChecker(outcome)
    resp = client.post(f"{_KEYS}/virustotal/check", headers=headers)
    assert resp.status_code == 200
    assert resp.json()["status"] == outcome
    assert resp.json()["checked_at"]
    assert app.state.provider_key_checker.calls == [("virustotal", _VT_KEY)]


def test_check_without_key_is_409(env):
    client, app, _ = env
    resp = client.post(f"{_KEYS}/shodan/check", headers=_user(client, app))
    assert resp.status_code == 409
    assert _err(resp) == "provider-key-not-configured"


def test_delete(env):
    client, app, _ = env
    headers = _user(client, app)
    client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=headers)
    resp = client.delete(f"{_KEYS}/virustotal", headers=headers)
    assert resp.status_code == 200 and resp.json()["status"] == "not_configured"
    assert _by_provider(client.get(_KEYS, headers=headers))["virustotal"]["status"] == "not_configured"


# --- use in enrichment -----------------------------------------------------------------

def test_enrichment_uses_the_users_keys_and_private_cache(env):
    client, app, fake = env
    headers = _user(client, app)
    client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=headers)
    client.post(f"{_KEYS}/virustotal/check", headers=headers)  # FakeChecker: verified
    assert client.post("/api/v1/enrich", json={"ioc": "8.8.8.8"}, headers=headers).status_code == 200
    call = fake.enrich_contexts[-1]
    assert call["credentials"] == {"virustotal": _VT_KEY}
    assert call["cache_namespace"] and call["cache_namespace"].startswith("user-")


def _namespace_of(client, fake, headers, path="/api/v1/enrich", body=None) -> str:
    first = len(fake.enrich_contexts)  # the route's own call (FakeService's
    # batch then records one context per item)
    assert client.post(path, json=body or {"ioc": "8.8.8.8"}, headers=headers).status_code == 200
    call = fake.enrich_contexts[first]
    assert call["credentials"] is None  # server keys only
    namespace = call["cache_namespace"]
    # Private, and never the own-key namespace (own-key results stay apart).
    assert namespace and not namespace.startswith("user-")
    return namespace


def test_server_key_callers_use_a_private_cache_namespace(env):
    # Server-key results (API-key clients) are cached per principal, so no
    # caller can learn (from from_cache, the timestamp or the response time)
    # that another one looked an IOC up. Signed-in users never use the
    # server keys (strict own-key mode).
    client, app, fake = env
    api_key = {"X-API-Key": _API_KEY}

    ns_key = _namespace_of(client, fake, api_key)
    assert _namespace_of(client, fake, api_key) == ns_key  # stable per client
    assert ns_key.startswith("principal-")
    # The batch route uses the same namespace as the single route.
    assert _namespace_of(
        client, fake, api_key, "/api/v1/enrich/batch", {"iocs": ["8.8.8.8"]}
    ) == ns_key
    # A user's own-key namespace never equals it.
    headers = _user(client, app, "ayse")
    client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=headers)
    client.post(f"{_KEYS}/virustotal/check", headers=headers)
    assert client.post("/api/v1/enrich", json={"ioc": "8.8.8.8"}, headers=headers).status_code == 200
    ns_user = fake.enrich_contexts[-1]["cache_namespace"]
    assert ns_user != ns_key and "ayse" not in ns_user


def test_batch_enrichment_uses_the_users_keys(env):
    client, app, fake = env
    headers = _user(client, app)
    client.post(f"{_KEYS}/abuseipdb", json={"api_key": _VT_KEY}, headers=headers)
    client.post(f"{_KEYS}/abuseipdb/check", headers=headers)  # FakeChecker: verified
    resp = client.post("/api/v1/enrich/batch", json={"iocs": ["8.8.8.8"]}, headers=headers)
    assert resp.status_code == 200
    assert {"abuseipdb": _VT_KEY} in [c["credentials"] for c in fake.enrich_contexts]


def test_service_passes_user_keys_to_every_batch_item():
    from ioc_enricher.web.schemas import BatchEnrichRequest
    from ioc_enricher.web.service import EnrichmentService

    seen = []

    class FakeEnricher:
        def enrich(self, ioc, save_report=None, use_cache=True, credentials=None, cache_namespace=None):
            seen.append((ioc, credentials, cache_namespace))
            raise ValueError("stop here")

    service = EnrichmentService(enricher=FakeEnricher())
    service.enrich_batch(
        BatchEnrichRequest(iocs=["8.8.8.8", "1.1.1.1"]),
        credentials={"virustotal": "k"}, cache_namespace="user-7",
    )
    assert seen == [
        ("8.8.8.8", {"virustotal": "k"}, "user-7"),
        ("1.1.1.1", {"virustotal": "k"}, "user-7"),
    ]


def test_service_passes_a_namespace_without_credentials():
    from ioc_enricher.web.schemas import EnrichRequest
    from ioc_enricher.web.service import EnrichmentService

    seen = []

    class FakeEnricher:
        def enrich(self, ioc, save_report=None, use_cache=True, credentials=None, cache_namespace=None):
            seen.append((credentials, cache_namespace))
            raise ValueError("stop here")

    service = EnrichmentService(enricher=FakeEnricher())
    with pytest.raises(Exception):
        service.enrich_single(EnrichRequest(ioc="8.8.8.8"), cache_namespace="principal-x")
    assert seen == [(None, "principal-x")]


def test_service_keeps_the_original_call_without_a_namespace():
    # Enrichers that predate namespaces (and the CLI path) are still called
    # with the original signature.
    from ioc_enricher.web.schemas import EnrichRequest
    from ioc_enricher.web.service import EnrichmentService

    class LegacyEnricher:
        def enrich(self, ioc, save_report=None, use_cache=True):
            raise ValueError("stop here")

    service = EnrichmentService(enricher=LegacyEnricher())
    with pytest.raises(Exception) as exc_info:
        service.enrich_single(EnrichRequest(ioc="8.8.8.8"))
    assert "unexpected keyword" not in str(exc_info.value)


def test_undecryptable_key_is_skipped_not_leaked(tmp_path, admin_hash):
    client, app, fake = _build(tmp_path, admin_hash)
    headers = _user(client, app)
    client.post(f"{_KEYS}/virustotal", json={"api_key": _VT_KEY}, headers=headers)
    client.post(f"{_KEYS}/virustotal/check", headers=headers)  # FakeChecker: verified
    # Encryption key rotated: the stored ciphertext no longer opens.
    from ioc_enricher.web.api.security.provider_key_vault import ProviderKeyVault
    import base64
    app.state.provider_key_vault = ProviderKeyVault(base64.urlsafe_b64decode(generate_key()))
    resp = client.post("/api/v1/enrich", json={"ioc": "8.8.8.8"}, headers=headers)
    # No usable key left: refused, never the server keys, nothing leaked.
    assert resp.status_code == 403 and _err(resp) == "provider-key-required"
    assert _VT_KEY not in resp.text
    assert fake.enrich_contexts == []


# --- the real checker's mapping (no network: provider class replaced) -----------------

@pytest.mark.parametrize(
    "status,failure,outcome,expected",
    [
        ("success", None, "http_200", "verified"),
        ("not_found", None, "http_404", "verified"),
        ("rate_limited", None, "http_429", "rate_limited"),
        ("rate_limited", "monthly_quota", "monthly_quota", "rate_limited"),
        ("rate_limited", None, "not_sent", "not_sent"),  # our own limiter
        ("timeout", "temporary", "timeout", "provider_unreachable"),
        ("error", "temporary", "dns", "provider_unreachable"),
        ("error", "temporary", "tls", "provider_unreachable"),
        ("error", "temporary", "connection", "provider_unreachable"),
        ("error", "key_rejected", "http_401", "invalid"),
        ("error", "key_rejected", "http_200", "invalid"),  # ZeroBounce
        ("error", "key_rejected", "http_403", "permission_denied"),
        ("error", None, "http_400", "unexpected_error"),
        ("error", "temporary", "http_503", "unexpected_error"),
        ("error", "temporary", "invalid_response", "unexpected_error"),
    ],
)
def test_checker_maps_provider_outcomes(monkeypatch, status, failure, outcome, expected):
    from ioc_enricher.models.result import ProviderResult, ProviderStatus
    from ioc_enricher.web.api.security import provider_key_check as mod

    probes = []

    class FakeVT:
        last_outcome = outcome

        def __init__(self, api_key, timeout, http_retries):
            assert http_retries == 0
            self.api_key = api_key

        def lookup_ip(self, ip):
            probes.append((self.api_key, ip))
            return ProviderResult(provider="VirusTotal", status=ProviderStatus(status), failure=failure)

    monkeypatch.setitem(mod._PROBES, "virustotal", (FakeVT, "lookup_ip", "8.8.8.8"))
    assert mod.check_provider_key("virustotal", "the-key") == expected
    assert probes == [("the-key", "8.8.8.8")]


def test_checker_never_raises(monkeypatch):
    from ioc_enricher.web.api.security import provider_key_check as mod

    class Boom:
        def __init__(self, api_key, timeout, http_retries):
            raise RuntimeError("the-key leaked?")

    monkeypatch.setitem(mod._PROBES, "shodan", (Boom, "lookup_ip", "8.8.8.8"))
    assert mod.check_provider_key("shodan", "the-key") == "unexpected_error"
    assert mod.check_provider_key("evilcorp", "the-key") == "unexpected_error"


def test_zerobounce_probe_uses_the_sandbox_address():
    from ioc_enricher.web.api.security import provider_key_check as mod

    assert mod._PROBES["zerobounce"][1:] == ("lookup_email", "valid@example.com")
