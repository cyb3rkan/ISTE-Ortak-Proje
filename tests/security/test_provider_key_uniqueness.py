"""
A provider API key can belong to only one account on this site.

Ciphertexts cannot be compared (every encryption uses a fresh nonce), so each
stored key also carries a *keyed fingerprint*: HMAC-SHA256 over the provider
and the key, with a key derived from (never equal to) the encryption key. A
unique index on (provider, fingerprint) makes the database refuse a second
account with the same key — atomically, so two concurrent saves cannot both
win. The fingerprint is one-way and keyed: a leaked database alone cannot be
used to test whether a given key is stored.

* The refusal is 409 ``provider-key-in-use``; it never names the other
  account and never echoes the key. The attempt is written to the admin audit
  log (provider only).
* The owner may re-save the same key; a key freed by deletion (of the key or
  of the account) can be registered again.
* Keys stored before this change get their fingerprint when the app starts.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
import sqlite3
from typing import Dict, List, Tuple

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.security.account_store import AccountStore
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.api.security.provider_key_vault import (
    ProviderKeyVault,
    backfill_provider_key_fingerprints,
    generate_key,
)
from ioc_enricher.web.settings import WebSettings

_JWT_SECRET = secrets.token_hex(32)
_PASSWORD = "Correct-Horse-Battery-9"
_AUTH = "/api/v1/auth"
_KEYS = "/api/v1/me/provider-keys"
_VT_KEY = "vt" + secrets.token_hex(30)


class _Mailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password("AdminStrongPass123")


def _build(tmp_path, admin_hash, encryption_key=None):
    settings = WebSettings(
        user_auth_enabled=True,
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username="admin",
        bootstrap_admin_password_hash=admin_hash,
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        provider_key_encryption_key=encryption_key or generate_key(),
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    app.state.mailer = _Mailer()
    app.state.provider_key_checker = lambda provider, key: "verified"
    return TestClient(app, raise_server_exceptions=False), app


@pytest.fixture()
def env(tmp_path, admin_hash):
    client, app = _build(tmp_path, admin_hash)
    return client, app, tmp_path / "accounts.db"


def _user(client, app, username) -> Dict[str, str]:
    email = f"{username}@example.com"
    client.post(f"{_AUTH}/register", json={"username": username, "email": email, "password": _PASSWORD})
    body = [m for m in app.state.mailer.sent if m[0] == email][-1][2]
    code = re.search(r"\b(\d{8})\b", body).group(1)
    client.post(f"{_AUTH}/verify-email", json={"email": email, "code": code})
    token = client.post(f"{_AUTH}/login", json={"username": username, "password": _PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _save(client, headers, key=_VT_KEY, provider="virustotal"):
    return client.post(f"{_KEYS}/{provider}", json={"api_key": key}, headers=headers)


def _status(client, headers, provider="virustotal") -> str:
    return {k["provider"]: k for k in client.get(_KEYS, headers=headers).json()["keys"]}[provider]["status"]


# --- one account per key --------------------------------------------------------------

def test_a_key_registered_by_one_account_is_refused_for_another(env):
    client, app, _ = env
    ayse, mehmet = _user(client, app, "ayse"), _user(client, app, "mehmet")
    assert _save(client, ayse).status_code == 200

    resp = _save(client, mehmet)
    assert resp.status_code == 409
    assert resp.json()["type"].endswith("/provider-key-in-use")
    # Never names the other account, never echoes the key.
    assert "ayse" not in resp.text and _VT_KEY not in resp.text and _VT_KEY[-4:] not in resp.text
    assert _status(client, mehmet) == "not_configured"
    assert _status(client, ayse) == "saved_unverified"


def test_the_owner_may_save_the_same_key_again(env):
    client, app, _ = env
    ayse = _user(client, app, "ayse")
    assert _save(client, ayse).status_code == 200
    assert _save(client, ayse).status_code == 200


def test_uniqueness_is_per_provider(env):
    client, app, _ = env
    ayse, mehmet = _user(client, app, "ayse"), _user(client, app, "mehmet")
    assert _save(client, ayse, provider="virustotal").status_code == 200
    assert _save(client, mehmet, provider="abuseipdb").status_code == 200


def test_a_deleted_key_can_be_registered_by_someone_else(env):
    client, app, _ = env
    ayse, mehmet = _user(client, app, "ayse"), _user(client, app, "mehmet")
    _save(client, ayse)
    assert client.delete(f"{_KEYS}/virustotal", headers=ayse).status_code == 200
    assert _save(client, mehmet).status_code == 200


def test_a_deleted_account_frees_its_keys(env):
    client, app, _ = env
    ayse, mehmet = _user(client, app, "ayse"), _user(client, app, "mehmet")
    _save(client, ayse)
    assert client.request("DELETE", "/api/v1/me", json={"current_password": _PASSWORD}, headers=ayse).status_code == 200
    assert _save(client, mehmet).status_code == 200


def test_the_refused_attempt_is_audited_without_the_key(env):
    client, app, db_path = env
    ayse, mehmet = _user(client, app, "ayse"), _user(client, app, "mehmet")
    _save(client, ayse)
    _save(client, mehmet)
    with sqlite3.connect(db_path) as db:
        rows = db.execute(
            "select actor, action, detail from admin_audit where action = 'provider-key-duplicate'"
        ).fetchall()
    assert rows == [("mehmet", "provider-key-duplicate", "virustotal")]


# --- what is stored ---------------------------------------------------------------------

def test_only_a_keyed_one_way_fingerprint_is_stored(env):
    client, app, db_path = env
    _save(client, _user(client, app, "ayse"))
    with sqlite3.connect(db_path) as db:
        fingerprint, ciphertext = db.execute("select fingerprint, ciphertext from provider_keys").fetchone()
    assert re.fullmatch(r"[0-9a-f]{64}", fingerprint)
    assert _VT_KEY not in fingerprint and _VT_KEY.encode() not in bytes(ciphertext)
    # Not a plain hash: without the server's key it cannot be recomputed.
    for plain in (_VT_KEY, f"virustotal{_VT_KEY}", f"virustotal\x1f{_VT_KEY}"):
        assert fingerprint != hashlib.sha256(plain.encode()).hexdigest()


def test_fingerprints_depend_on_the_server_key_and_the_provider():
    a = ProviderKeyVault(base64.urlsafe_b64decode(generate_key()))
    b = ProviderKeyVault(base64.urlsafe_b64decode(generate_key()))
    assert a.fingerprint("virustotal", _VT_KEY) == a.fingerprint("virustotal", _VT_KEY)
    assert a.fingerprint("virustotal", _VT_KEY) != b.fingerprint("virustotal", _VT_KEY)
    assert a.fingerprint("virustotal", _VT_KEY) != a.fingerprint("abuseipdb", _VT_KEY)
    assert "<key hidden>" in repr(a)


# --- keys stored before this change -----------------------------------------------------

def test_existing_keys_get_a_fingerprint_and_are_then_unique(tmp_path, admin_hash):
    encryption_key = generate_key()
    client, app = _build(tmp_path, admin_hash, encryption_key)
    ayse, mehmet = _user(client, app, "ayse"), _user(client, app, "mehmet")
    _save(client, ayse)
    db_path = tmp_path / "accounts.db"
    with sqlite3.connect(db_path) as db:  # as written by the previous version
        db.execute("update provider_keys set fingerprint = null")

    # Restart: the missing fingerprint is filled in from the stored key.
    client, app = _build(tmp_path, admin_hash, encryption_key)
    with sqlite3.connect(db_path) as db:
        assert db.execute("select count(*) from provider_keys where fingerprint is null").fetchone()[0] == 0
    mehmet = {"Authorization": "Bearer " + client.post(
        f"{_AUTH}/login", json={"username": "mehmet", "password": _PASSWORD}).json()["access_token"]}
    assert _save(client, mehmet).status_code == 409


def test_backfill_reports_existing_duplicates_without_failing(tmp_path):
    vault = ProviderKeyVault(base64.urlsafe_b64decode(generate_key()))
    store = AccountStore(str(tmp_path / "accounts.db"))
    ids = []
    for name in ("ayse", "mehmet"):
        record = store.create_user(username=name, email=f"{name}@example.com", password_hash="x")
        ids.append(record.id)
        nonce, ciphertext = vault.encrypt(record.id, "virustotal", _VT_KEY)
        store.save_provider_key(record.id, "virustotal", nonce, ciphertext, last4=None)
    result = backfill_provider_key_fingerprints(store, vault)
    assert result == {"fingerprinted": 1, "duplicates": 1, "undecryptable": 0}
