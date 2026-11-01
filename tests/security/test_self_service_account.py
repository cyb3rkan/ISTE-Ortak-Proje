"""
Self-service account management (``/api/v1/me``) for registered accounts.

* ``POST /me/password``         — current password required; every other
  session ends, this device gets fresh tokens.
* ``POST /me/email``            — current password required; a code goes to
  the NEW address; the address changes only after ``/me/email/confirm``.
  The old address is told about the change.
* ``POST /me/sessions/revoke``  — signs out everywhere (this device too).
* ``DELETE /me``                — current password required; the username is
  held for a day; admins cannot delete themselves.

The env bootstrap admin has no stored account and gets 403.
"""
from __future__ import annotations

import re
import secrets
from typing import List, Tuple

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.security.account_store import AccountStore
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

_SECRET = secrets.token_hex(32)
_PW = "Kirmizi.Elma!Agac9"
_NEW_PW = "Deniz-Kenari.Kahve42"
_ADMIN = "rootadmin"
_ADMIN_PW = "BootstrapAdmin!Pass77"


class _Mailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


@pytest.fixture()
def env(tmp_path):
    settings = WebSettings(
        user_auth_enabled=True, jwt_secret_key=_SECRET, rate_limit_enabled=False,
        accounts_db_path=str(tmp_path / "accounts.db"),
        bootstrap_admin_username=_ADMIN, bootstrap_admin_password_hash=hash_password(_ADMIN_PW),
    )
    app = create_app(settings)
    mailer = _Mailer()
    app.state.mailer = mailer
    store: AccountStore = app.state.account_store
    return TestClient(app, raise_server_exceptions=False), store, mailer


def _user(store: AccountStore, username="ayse", email="ayse@example.com", role="user"):
    rec = store.create_user(username=username, email=email, password_hash=hash_password(_PW), role=role)
    with store._connect(create=False) as conn:
        conn.execute("UPDATE users SET email_verified_at = 1 WHERE id = ?", (rec.id,))
    return rec


def _login(client: TestClient, username="ayse", password=_PW) -> str:
    client.cookies.clear()
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _me(client: TestClient, token: str) -> int:
    return client.get("/api/v1/auth/me", headers=_auth(token)).status_code


# --- password ----------------------------------------------------------------

def test_change_password_ends_other_sessions_keeps_this_one(env) -> None:
    client, store, _ = env
    _user(store)
    other_device = _login(client)
    this_device = _login(client)
    r = client.post("/api/v1/me/password", headers=_auth(this_device),
                    json={"current_password": _PW, "new_password": _NEW_PW})
    assert r.status_code == 200, r.text
    fresh = r.json()["access_token"]
    assert _me(client, fresh) == 200
    assert _me(client, other_device) == 401
    assert _me(client, this_device) == 401
    client.cookies.clear()
    assert client.post("/api/v1/auth/login", json={"username": "ayse", "password": _PW}).status_code == 401
    assert _login(client, password=_NEW_PW)


def test_change_password_wrong_current_is_refused(env) -> None:
    client, store, _ = env
    _user(store)
    token = _login(client)
    r = client.post("/api/v1/me/password", headers=_auth(token),
                    json={"current_password": "wrong-password-xyz", "new_password": _NEW_PW})
    assert r.status_code == 403
    assert r.json()["type"].endswith("/invalid-current-password")
    assert _me(client, token) == 200


@pytest.mark.parametrize("new", ["Password1234!", "ayse-uzun-parola-1", "short"])
def test_change_password_applies_the_password_policy(env, new) -> None:
    client, store, _ = env
    _user(store)
    token = _login(client)
    r = client.post("/api/v1/me/password", headers=_auth(token),
                    json={"current_password": _PW, "new_password": new})
    assert r.status_code == 422


def test_requires_a_signed_in_user(env) -> None:
    client, _, _ = env
    r = client.post("/api/v1/me/password", json={"current_password": _PW, "new_password": _NEW_PW})
    assert r.status_code == 401


def test_bootstrap_admin_has_no_stored_account(env) -> None:
    client, _, _ = env
    token = _login(client, _ADMIN, _ADMIN_PW)
    r = client.post("/api/v1/me/password", headers=_auth(token),
                    json={"current_password": _ADMIN_PW, "new_password": _NEW_PW})
    assert r.status_code == 403
    assert r.json()["type"].endswith("/stored-account-required")


# --- e-mail ------------------------------------------------------------------

def _code_for(mailer: _Mailer, address: str) -> str:
    body = [b for (to, _, b) in mailer.sent if to == address][-1]
    return re.search(r"\b(\d{8})\b", body).group(1)


def test_change_email_needs_the_code_sent_to_the_new_address(env) -> None:
    client, store, mailer = env
    rec = _user(store)
    token = _login(client)
    r = client.post("/api/v1/me/email", headers=_auth(token),
                    json={"new_email": "Ayse.Yeni@Example.com", "current_password": _PW})
    assert r.status_code == 202
    assert store.get_by_id(rec.id).email == "ayse@example.com"  # not yet
    code = _code_for(mailer, "ayse.yeni@example.com")

    r = client.post("/api/v1/me/email/confirm", headers=_auth(token), json={"code": code})
    assert r.status_code == 200, r.text
    assert store.get_by_id(rec.id).email == "ayse.yeni@example.com"
    # The old address is told, without any code.
    notices = [b for (to, _, b) in mailer.sent if to == "ayse@example.com"]
    assert notices and not re.search(r"\b\d{8}\b", notices[-1])


def test_change_email_right_after_a_code_says_wait_not_sent(env) -> None:
    # A verification code went out moments ago (e.g. just registered): the
    # cooldown blocks a new one. The answer must say so (429 + Retry-After),
    # not claim a code was sent.
    client, store, mailer = env
    rec = _user(store)
    store.issue_code(rec.id, "email_verification", "x" * 64, ttl_seconds=600)
    token = _login(client)
    r = client.post("/api/v1/me/email", headers=_auth(token),
                    json={"new_email": "yeni@example.com", "current_password": _PW})
    assert r.status_code == 429
    assert r.json()["type"].endswith("/rate-limit")
    assert int(r.headers["retry-after"]) >= 1
    assert not [m for m in mailer.sent if m[0] == "yeni@example.com"]


def test_change_email_wrong_code(env) -> None:
    client, store, mailer = env
    _user(store)
    token = _login(client)
    client.post("/api/v1/me/email", headers=_auth(token),
                json={"new_email": "yeni@example.com", "current_password": _PW})
    good = _code_for(mailer, "yeni@example.com")
    bad = f"{(int(good) + 1) % 10**8:08d}"
    r = client.post("/api/v1/me/email/confirm", headers=_auth(token), json={"code": bad})
    assert r.status_code == 400
    assert r.json()["type"].endswith("/invalid-code")


def test_change_email_to_a_taken_address_reveals_nothing(env) -> None:
    client, store, mailer = env
    _user(store)
    _user(store, "baska", "baska@example.com")
    token = _login(client)
    r = client.post("/api/v1/me/email", headers=_auth(token),
                    json={"new_email": "baska@example.com", "current_password": _PW})
    assert r.status_code == 202
    assert not [m for m in mailer.sent if m[0] == "baska@example.com"]


def test_change_email_wrong_password(env) -> None:
    client, store, mailer = env
    _user(store)
    token = _login(client)
    r = client.post("/api/v1/me/email", headers=_auth(token),
                    json={"new_email": "yeni@example.com", "current_password": "wrong-password-xyz"})
    assert r.status_code == 403
    assert not mailer.sent


# --- sign out everywhere -----------------------------------------------------

def test_revoke_sessions_signs_out_everywhere(env) -> None:
    client, store, _ = env
    _user(store)
    a, b = _login(client), _login(client)
    r = client.post("/api/v1/me/sessions/revoke", headers=_auth(b))
    assert r.status_code == 200
    assert _me(client, a) == 401
    assert _me(client, b) == 401
    assert _me(client, _login(client)) == 200  # a new login works


# --- delete ------------------------------------------------------------------

def test_delete_own_account(env) -> None:
    client, store, _ = env
    rec = _user(store)
    token = _login(client)
    r = client.request("DELETE", "/api/v1/me", headers=_auth(token), json={"current_password": _PW})
    assert r.status_code == 200, r.text
    assert store.get_by_id(rec.id) is None
    assert _me(client, token) == 401
    # The username is held for a while (no instant impersonation).
    with pytest.raises(Exception):
        store.create_user(username="ayse", email="baska@example.com", password_hash="h")


def test_delete_needs_the_password(env) -> None:
    client, store, _ = env
    rec = _user(store)
    token = _login(client)
    r = client.request("DELETE", "/api/v1/me", headers=_auth(token),
                       json={"current_password": "wrong-password-xyz"})
    assert r.status_code == 403
    assert store.get_by_id(rec.id) is not None


def test_admin_cannot_delete_themselves(env) -> None:
    client, store, _ = env
    rec = _user(store, "yonetici", "yonetici@example.com", role="admin")
    token = _login(client, "yonetici")
    r = client.request("DELETE", "/api/v1/me", headers=_auth(token), json={"current_password": _PW})
    assert r.status_code == 403
    assert store.get_by_id(rec.id) is not None


def test_cooldown_answer_does_not_reveal_a_taken_address(env) -> None:
    # Within the cooldown a free and a taken address get the same 429, so
    # the response cannot be used to test whether an address is registered.
    client, store, mailer = env
    _user(store)
    _user(store, "baska", "baska@example.com")
    token = _login(client)
    first = client.post("/api/v1/me/email", headers=_auth(token),
                        json={"new_email": "bos@example.com", "current_password": _PW})
    assert first.status_code == 202
    free = client.post("/api/v1/me/email", headers=_auth(token),
                       json={"new_email": "bos2@example.com", "current_password": _PW})
    taken = client.post("/api/v1/me/email", headers=_auth(token),
                        json={"new_email": "baska@example.com", "current_password": _PW})
    assert free.status_code == taken.status_code == 429
    assert not [m for m in mailer.sent if m[0] == "baska@example.com"]


def test_code_is_bound_to_the_address_it_was_sent_to(env) -> None:
    # Code goes to A; within the cooldown the pending address is switched to
    # B (429, no code for B). A's code must not move the account to B, an
    # address nobody proved they control.
    client, store, mailer = env
    rec = _user(store)
    token = _login(client)
    assert client.post("/api/v1/me/email", headers=_auth(token),
                       json={"new_email": "a@example.com", "current_password": _PW}).status_code == 202
    code_a = _code_for(mailer, "a@example.com")
    assert client.post("/api/v1/me/email", headers=_auth(token),
                       json={"new_email": "b@example.com", "current_password": _PW}).status_code == 429
    r = client.post("/api/v1/me/email/confirm", headers=_auth(token), json={"code": code_a})
    assert r.status_code == 400
    assert store.get_by_id(rec.id).email == "ayse@example.com"


def test_email_change_code_cannot_be_spent_on_verify_email(env) -> None:
    client, store, mailer = env
    rec = _user(store)
    token = _login(client)
    client.post("/api/v1/me/email", headers=_auth(token),
                json={"new_email": "a@example.com", "current_password": _PW})
    code_a = _code_for(mailer, "a@example.com")
    client.post("/api/v1/auth/verify-email", json={"email": "ayse@example.com", "code": code_a})
    r = client.post("/api/v1/me/email/confirm", headers=_auth(token), json={"code": code_a})
    assert r.status_code == 200
    assert store.get_by_id(rec.id).email == "a@example.com"
