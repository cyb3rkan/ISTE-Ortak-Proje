"""
Strict own-key mode for signed-in users (product decision, see the plan in
docs: "kullanıcı kendi doğrulanmış key'i olmadan analiz yaptıramaz").

* A signed-in user enriches only with their own *verified* provider keys.
  Saved-but-unchecked, invalid or undecryptable keys are not used, and the
  server keys are never a fallback.
* Without a usable key the request is refused (403 provider-key-required)
  before any provider is called and before any IOC unit is charged.
* Administrators (the bootstrap admin included) do not analyse at all: 403
  admin-analysis-not-allowed (see test_admin_separation).
* API-key (server-to-server) clients are exempt and keep the server keys.
* The cache namespace changes with the set of verified providers, so a result
  produced with fewer providers is not served after a key is added.
* A re-check that fails transiently (rate limit, unreachable, unexpected) does
  not take "verified" away; only invalid / permission_denied do.
"""
from __future__ import annotations

import re
import secrets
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
_ABUSE_KEY = "ab" + secrets.token_hex(30)
_API_KEY = "api-" + secrets.token_urlsafe(32)
_AUTH = "/api/v1/auth"
_KEYS = "/api/v1/me/provider-keys"
_ENRICH = "/api/v1/enrich"
_BATCH = "/api/v1/enrich/batch"


class FakeMailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


class FakeChecker:
    def __init__(self, status: str = "verified") -> None:
        self.status = status

    def __call__(self, provider: str, api_key: str) -> str:
        return self.status


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_ADMIN_PASS)


def _build(tmp_path, admin_hash, **overrides):
    values = dict(
        user_auth_enabled=True,
        auth_enabled=True,
        api_keys=[_API_KEY],
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username="admin",
        bootstrap_admin_password_hash=admin_hash,
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        provider_key_encryption_key=generate_key(),
        rate_limit_enabled=False,
    )
    values.update(overrides)
    app = create_app(WebSettings(**values))
    fake = FakeService()
    app.dependency_overrides[get_enrichment_service] = lambda: fake
    app.state.mailer = FakeMailer()
    app.state.provider_key_checker = FakeChecker()
    return TestClient(app, raise_server_exceptions=False), app, fake


@pytest.fixture()
def env(tmp_path, admin_hash):
    return _build(tmp_path, admin_hash)


def _type(resp) -> str:
    return resp.json()["type"].rsplit("/", 1)[-1]


def _user(client, app, username="ayse") -> Dict[str, str]:
    email = f"{username}@example.com"
    client.post(f"{_AUTH}/register", json={"username": username, "email": email, "password": _PASSWORD})
    body = [m for m in app.state.mailer.sent if m[0] == email][-1][2]
    code = re.search(r"\b(\d{8})\b", body).group(1)
    client.post(f"{_AUTH}/verify-email", json={"email": email, "code": code})
    token = client.post(f"{_AUTH}/login", json={"username": username, "password": _PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _admin(client) -> Dict[str, str]:
    token = client.post(f"{_AUTH}/login", json={"username": "admin", "password": _ADMIN_PASS}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _save(client, headers, provider, key, *, app, check_as="verified") -> None:
    """Store a key; one that is not verified is as an earlier version left it."""
    app.state.provider_key_checker = FakeChecker("verified")
    assert client.post(f"{_KEYS}/{provider}", json={"api_key": key}, headers=headers).status_code == 200
    if check_as != "verified":
        set_stored_key(app, provider, check_as)


def _status(client, headers, provider) -> str:
    keys = {k["provider"]: k for k in client.get(_KEYS, headers=headers).json()["keys"]}
    return keys[provider]["status"]


# --- refusal -------------------------------------------------------------------------

@pytest.mark.parametrize("path,body", [(_ENRICH, {"ioc": "8.8.8.8"}), (_BATCH, {"iocs": ["8.8.8.8"]})])
def test_user_without_keys_is_refused_before_the_service(env, path, body):
    client, app, fake = env
    resp = client.post(path, json=body, headers=_user(client, app))
    assert resp.status_code == 403
    assert _type(resp) == "provider-key-required"
    assert "API Key" in resp.json()["detail"]
    assert fake.enrich_contexts == [] and fake.enrich_calls == [] and fake.batch_calls == []


@pytest.mark.parametrize("status", ["saved_unverified", "invalid", "permission_denied", "rate_limited"])
def test_a_key_that_is_not_verified_is_not_enough(env, status):
    client, app, fake = env
    headers = _user(client, app)
    _save(client, headers, "virustotal", _VT_KEY, check_as=status, app=app)
    assert _status(client, headers, "virustotal") == status
    resp = client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers)
    assert resp.status_code == 403 and _type(resp) == "provider-key-required"
    assert fake.enrich_contexts == []


def test_bootstrap_admin_is_told_to_use_a_registered_account(env):
    client, _, fake = env
    resp = client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=_admin(client))
    assert resp.status_code == 403 and _type(resp) == "admin-analysis-not-allowed"
    assert "analisti hesabı" in resp.json()["detail"]
    assert fake.enrich_contexts == []


def test_refusal_charges_no_ioc_units(tmp_path, admin_hash):
    client, app, fake = _build(tmp_path, admin_hash, rate_limit_enabled=True, daily_ioc_quota=1)
    headers = _user(client, app)
    for _ in range(3):
        assert client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers).status_code == 403
    _save(client, headers, "virustotal", _VT_KEY, check_as="verified", app=app)
    # The daily quota of one unit is still whole.
    assert client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers).status_code == 200


def test_without_an_encryption_key_users_cannot_enrich(tmp_path, admin_hash):
    client, app, fake = _build(tmp_path, admin_hash, provider_key_encryption_key=None)
    resp = client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=_user(client, app))
    assert resp.status_code == 503
    assert fake.enrich_contexts == []


def test_account_store_outage_fails_closed(env, monkeypatch):
    client, app, fake = env
    headers = _user(client, app)
    _save(client, headers, "virustotal", _VT_KEY, check_as="verified", app=app)
    from ioc_enricher.web.api.security.account_store import AccountStoreUnavailable

    def down(*_a, **_k):
        raise AccountStoreUnavailable("down")

    monkeypatch.setattr(app.state.account_store, "list_provider_keys", down)
    resp = client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers)
    assert resp.status_code == 503
    assert fake.enrich_contexts == []


def test_undecryptable_verified_key_is_not_used(env):
    client, app, fake = env
    headers = _user(client, app)
    _save(client, headers, "virustotal", _VT_KEY, check_as="verified", app=app)
    import base64

    from ioc_enricher.web.api.security.provider_key_vault import ProviderKeyVault
    app.state.provider_key_vault = ProviderKeyVault(base64.urlsafe_b64decode(generate_key()))
    resp = client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers)
    assert resp.status_code == 403 and _type(resp) == "provider-key-required"
    assert fake.enrich_contexts == []


# --- use --------------------------------------------------------------------------------

def test_only_verified_keys_are_passed(env):
    client, app, fake = env
    headers = _user(client, app)
    _save(client, headers, "virustotal", _VT_KEY, check_as="verified", app=app)
    _save(client, headers, "abuseipdb", _ABUSE_KEY, check_as="saved_unverified", app=app)
    assert client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers).status_code == 200
    assert fake.enrich_contexts[-1]["credentials"] == {"virustotal": _VT_KEY}


def test_batch_uses_the_verified_keys(env):
    client, app, fake = env
    headers = _user(client, app)
    _save(client, headers, "abuseipdb", _ABUSE_KEY, check_as="verified", app=app)
    assert client.post(_BATCH, json={"iocs": ["8.8.8.8"]}, headers=headers).status_code == 200
    assert {"abuseipdb": _ABUSE_KEY} in [c["credentials"] for c in fake.enrich_contexts]


def test_namespace_follows_the_verified_key_set(env):
    client, app, fake = env
    headers = _user(client, app)
    _save(client, headers, "virustotal", _VT_KEY, check_as="verified", app=app)
    client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers)
    first = fake.enrich_contexts[-1]["cache_namespace"]
    client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers)
    assert fake.enrich_contexts[-1]["cache_namespace"] == first  # stable

    _save(client, headers, "abuseipdb", _ABUSE_KEY, check_as="verified", app=app)
    client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers)
    second = fake.enrich_contexts[-1]["cache_namespace"]
    assert first.startswith("user-") and second.startswith("user-")
    assert second != first
    # Another user never shares it.
    other = _user(client, app, "mehmet")
    # Their own key: a key belongs to one account only (test_provider_key_uniqueness.py).
    _save(client, other, "virustotal", "vt" + secrets.token_hex(30), check_as="verified", app=app)
    client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=other)
    assert fake.enrich_contexts[-1]["cache_namespace"] not in {first, second}


def test_api_key_clients_keep_the_server_keys(env):
    client, _, fake = env
    resp = client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers={"X-API-Key": _API_KEY})
    assert resp.status_code == 200
    call = fake.enrich_contexts[-1]
    assert call["credentials"] is None
    assert call["cache_namespace"] and not call["cache_namespace"].startswith("user-")


# --- re-checks ----------------------------------------------------------------------------

@pytest.mark.parametrize("transient", ["rate_limited", "provider_unreachable", "unexpected_error"])
def test_transient_recheck_keeps_verified(env, transient):
    client, app, _ = env
    headers = _user(client, app)
    _save(client, headers, "virustotal", _VT_KEY, check_as="verified", app=app)
    set_stored_key(app, "virustotal", "verified")
    app.state.provider_key_checker = FakeChecker(transient)
    resp = client.post(f"{_KEYS}/virustotal/check", headers=headers)
    assert resp.status_code == 200 and resp.json()["status"] == "verified"
    assert resp.json()["checked_at"] is not None


@pytest.mark.parametrize("rejected", ["invalid", "permission_denied"])
def test_rejected_recheck_drops_verified(env, rejected):
    client, app, _ = env
    headers = _user(client, app)
    _save(client, headers, "virustotal", _VT_KEY, check_as="verified", app=app)
    set_stored_key(app, "virustotal", "verified")
    app.state.provider_key_checker = FakeChecker(rejected)
    resp = client.post(f"{_KEYS}/virustotal/check", headers=headers)
    assert resp.json()["status"] == rejected
    assert client.post(_ENRICH, json={"ioc": "8.8.8.8"}, headers=headers).status_code == 403


def test_transient_check_of_an_unverified_key_is_reported(env):
    client, app, _ = env
    headers = _user(client, app)
    _save(client, headers, "virustotal", _VT_KEY, check_as="saved_unverified", app=app)
    app.state.provider_key_checker = FakeChecker("rate_limited")
    assert client.post(f"{_KEYS}/virustotal/check", headers=headers).status_code == 200
    assert _status(client, headers, "virustotal") == "rate_limited"
