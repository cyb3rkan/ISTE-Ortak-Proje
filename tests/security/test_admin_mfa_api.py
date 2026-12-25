"""
Administrator two-factor sign-in (TOTP) end to end.

* Enrollment: ``/me/mfa`` (status), ``/me/mfa/setup``, ``/me/mfa/activate``,
  ``/me/mfa/disable``. The secret is stored encrypted, never in clear; no
  encryption key means no MFA (503), not a plaintext fallback.
* Sign-in: an account with MFA gets no session from ``/auth/login`` — only a
  short-lived ``mfa_token`` for ``/auth/login/mfa``. A code works once (its
  time step is recorded), recovery codes once each, and failures are capped.
* Policy: with ``require_admin_mfa`` (the default) admin routes need a
  session that passed MFA; the enrollment routes stay open.
* The env bootstrap admin uses ``bootstrap_admin_totp_secret``.
"""
from __future__ import annotations

import re
import sqlite3
import time
from typing import Dict, List, Optional, Tuple

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security import totp
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.api.security.provider_key_vault import generate_key
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService

import secrets as _secrets

_JWT_SECRET = _secrets.token_hex(32)
_ADMIN_PASS = "AdminStrongPass123"
_PASSWORD = "Correct-Horse-Battery-9"
_AUTH = "/api/v1/auth"
_MFA = "/api/v1/me/mfa"
_ADMIN_USERS = "/api/v1/admin/users"
_BOOTSTRAP_SECRET = totp.generate_secret()


class FakeMailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_ADMIN_PASS)


def _build(tmp_path, admin_hash, *, require_admin_mfa=True, with_key=True,
           bootstrap_secret: Optional[str] = None) -> Tuple[TestClient, object]:
    settings = WebSettings(
        user_auth_enabled=True,
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username="admin",
        bootstrap_admin_password_hash=admin_hash,
        bootstrap_admin_totp_secret=bootstrap_secret,
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        provider_key_encryption_key=generate_key() if with_key else None,
        require_admin_mfa=require_admin_mfa,
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    app.dependency_overrides[get_enrichment_service] = lambda: FakeService()
    app.state.mailer = FakeMailer()
    return TestClient(app, raise_server_exceptions=False), app


@pytest.fixture()
def env(tmp_path, admin_hash):
    return _build(tmp_path, admin_hash)


def _err(resp) -> str:
    return resp.json()["type"].rsplit("/", 1)[-1]


def _register(client, app, username="ayse") -> None:
    email = f"{username}@example.com"
    client.post(f"{_AUTH}/register",
                json={"username": username, "email": email, "password": _PASSWORD})
    body = [m for m in app.state.mailer.sent if m[0] == email][-1][2]
    code = re.search(r"\b(\d{8})\b", body).group(1)
    assert client.post(f"{_AUTH}/verify-email",
                       json={"email": email, "code": code}).status_code == 200


def _login(client, username="ayse", password=_PASSWORD):
    return client.post(f"{_AUTH}/login", json={"username": username, "password": password})


def _bearer(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _user(client, app, username="ayse", role: Optional[str] = None) -> Dict[str, str]:
    _register(client, app, username)
    if role:
        store = app.state.account_store
        store.set_role(store.get_by_username(username).id, role)
    return _bearer(_login(client, username).json()["access_token"])


def _code(secret: str, offset_steps: int = 0) -> str:
    return totp.code_at(secret, time.time() + offset_steps * totp.STEP_SECONDS)


def _enroll(client, headers) -> Tuple[str, List[str]]:
    """Set up and activate MFA; returns (secret, recovery codes)."""
    setup = client.post(f"{_MFA}/setup", headers=headers, json={"password": _PASSWORD})
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    activated = client.post(f"{_MFA}/activate", headers=headers, json={"code": _code(secret)})
    assert activated.status_code == 200, activated.text
    return secret, activated.json()["recovery_codes"]


def _mfa_login(client, mfa_token: str, **proof):
    return client.post(f"{_AUTH}/login/mfa", json={"mfa_token": mfa_token, **proof})


def _signed_in_with_mfa(client, secret: str, username="ayse", password=_PASSWORD,
                        offset_steps=1) -> Dict[str, str]:
    challenge = _login(client, username, password)
    assert challenge.status_code == 200 and challenge.json()["mfa_required"] is True
    resp = _mfa_login(client, challenge.json()["mfa_token"], code=_code(secret, offset_steps))
    assert resp.status_code == 200, resp.text
    return _bearer(resp.json()["access_token"])


# --- enrollment -----------------------------------------------------------------------

def test_mfa_routes_need_a_signed_in_user(env):
    client, _ = env
    assert client.get(_MFA).status_code == 401
    assert client.post(f"{_MFA}/setup", json={"password": _PASSWORD}).status_code == 401


def test_setup_returns_an_authenticator_uri_and_stores_the_secret_encrypted(env, tmp_path):
    client, app = env
    headers = _user(client, app)
    resp = client.post(f"{_MFA}/setup", headers=headers, json={"password": _PASSWORD})
    assert resp.status_code == 200
    body = resp.json()
    assert totp.is_valid_secret(body["secret"])
    assert body["otpauth_uri"].startswith("otpauth://totp/IOC%20Enricher:ayse?")
    assert client.get(_MFA, headers=headers).json() == {
        "enabled": False, "pending": True, "recovery_codes_left": 0,
    }
    conn = sqlite3.connect(tmp_path / "accounts.db")
    try:
        dump = "\n".join(conn.iterdump())
    finally:
        conn.close()
    assert body["secret"] not in dump


def test_setup_needs_the_current_password(env):
    """A stolen access token alone cannot bind the account to an attacker's
    authenticator: setting up a second factor proves the password."""
    client, app = env
    headers = _user(client, app)
    wrong = client.post(f"{_MFA}/setup", headers=headers, json={"password": "not-my-password-1"})
    assert wrong.status_code == 403 and _err(wrong) == "invalid-current-password"
    assert client.post(f"{_MFA}/setup", headers=headers).status_code == 422
    store = app.state.account_store
    assert store.get_mfa(store.get_by_username("ayse").id) is None


def test_activation_needs_a_valid_code_and_returns_recovery_codes(env):
    client, app = env
    headers = _user(client, app)
    secret = client.post(f"{_MFA}/setup", headers=headers, json={"password": _PASSWORD}).json()["secret"]
    wrong = client.post(f"{_MFA}/activate", headers=headers, json={"code": "000000"})
    assert wrong.status_code == 400 and _err(wrong) == "invalid-code"
    ok = client.post(f"{_MFA}/activate", headers=headers, json={"code": _code(secret)})
    assert ok.status_code == 200
    codes = ok.json()["recovery_codes"]
    assert len(codes) == 10 and all(re.fullmatch(r"[a-z2-9]{5}-[a-z2-9]{5}", c) for c in codes)
    assert client.get(_MFA, headers=headers).json() == {
        "enabled": True, "pending": False, "recovery_codes_left": 10,
    }


def test_activation_without_setup_is_a_conflict(env):
    client, app = env
    headers = _user(client, app)
    resp = client.post(f"{_MFA}/activate", headers=headers, json={"code": "123456"})
    assert resp.status_code == 409 and _err(resp) == "mfa-state"


def test_setup_while_enabled_is_a_conflict(env):
    client, app = env
    headers = _user(client, app)
    _enroll(client, headers)
    resp = client.post(f"{_MFA}/setup", headers=headers, json={"password": _PASSWORD})
    assert resp.status_code == 409 and _err(resp) == "mfa-state"


def test_without_an_encryption_key_mfa_is_unavailable_not_plaintext(tmp_path, admin_hash):
    client, app = _build(tmp_path, admin_hash, with_key=False)
    headers = _user(client, app)
    resp = client.post(f"{_MFA}/setup", headers=headers, json={"password": _PASSWORD})
    assert resp.status_code == 503 and _err(resp) == "mfa-unavailable"
    assert app.state.account_store.get_mfa(app.state.account_store.get_by_username("ayse").id) is None


def test_bootstrap_admin_cannot_enroll_through_the_api(tmp_path, admin_hash):
    client, _ = _build(tmp_path, admin_hash, require_admin_mfa=False)
    headers = _bearer(_login(client, "admin", _ADMIN_PASS).json()["access_token"])
    resp = client.post(f"{_MFA}/setup", headers=headers, json={"password": _ADMIN_PASS})
    assert resp.status_code == 403 and _err(resp) == "stored-account-required"


def test_disable_needs_the_password_and_a_code(env):
    client, app = env
    headers = _user(client, app)
    secret, _ = _enroll(client, headers)
    bad_password = client.post(f"{_MFA}/disable", headers=headers,
                               json={"password": "wrong-password-123", "code": _code(secret, 1)})
    assert bad_password.status_code == 403 and _err(bad_password) == "invalid-current-password"
    bad_code = client.post(f"{_MFA}/disable", headers=headers,
                           json={"password": _PASSWORD, "code": "000000"})
    assert bad_code.status_code == 400 and _err(bad_code) == "invalid-code"
    ok = client.post(f"{_MFA}/disable", headers=headers,
                     json={"password": _PASSWORD, "code": _code(secret, 1)})
    assert ok.status_code == 200
    assert client.get(_MFA, headers=headers).json()["enabled"] is False
    assert "access_token" in _login(client).json()        # plain sign-in again


def test_enable_and_disable_are_audited(env):
    client, app = env
    headers = _user(client, app)
    secret, _ = _enroll(client, headers)
    client.post(f"{_MFA}/disable", headers=headers,
                json={"password": _PASSWORD, "code": _code(secret, 1)})
    actions = [e.action for e in app.state.account_store.list_audit()[0]]
    assert actions == ["mfa-disable", "mfa-enable"]


# --- sign-in ----------------------------------------------------------------------------

def test_password_alone_gives_no_session_to_an_mfa_account(env):
    client, app = env
    headers = _user(client, app)
    _enroll(client, headers)
    client.cookies.clear()
    resp = _login(client)
    assert resp.status_code == 200
    body = resp.json()
    assert body["mfa_required"] is True and body["mfa_token"]
    assert "access_token" not in body
    assert "ioc_refresh_token" not in " ".join(resp.headers.get_list("set-cookie"))


def test_mfa_token_is_not_a_bearer_token(env):
    client, app = env
    headers = _user(client, app)
    _enroll(client, headers)
    mfa_token = _login(client).json()["mfa_token"]
    assert client.get(f"{_AUTH}/me", headers=_bearer(mfa_token)).status_code == 401


def test_a_valid_code_completes_the_sign_in(env):
    client, app = env
    secret, _ = _enroll(client, _user(client, app))
    headers = _signed_in_with_mfa(client, secret)
    assert client.get(f"{_AUTH}/me", headers=headers).status_code == 200


def test_a_code_is_accepted_once(env):
    client, app = env
    secret, _ = _enroll(client, _user(client, app))
    code = _code(secret, 1)
    first = _mfa_login(client, _login(client).json()["mfa_token"], code=code)
    again = _mfa_login(client, _login(client).json()["mfa_token"], code=code)
    assert first.status_code == 200
    assert again.status_code == 401


def test_the_activation_code_cannot_be_reused_to_sign_in(env):
    client, app = env
    headers = _user(client, app)
    setup = client.post(f"{_MFA}/setup", headers=headers, json={"password": _PASSWORD}).json()
    code = _code(setup["secret"])
    client.post(f"{_MFA}/activate", headers=headers, json={"code": code})
    assert _mfa_login(client, _login(client).json()["mfa_token"], code=code).status_code == 401


def test_wrong_codes_get_one_uniform_401(env):
    client, app = env
    _enroll(client, _user(client, app))
    mfa_token = _login(client).json()["mfa_token"]
    for proof in ({"code": "000000"}, {"recovery_code": "aaaaa-bbbbb"}):
        resp = _mfa_login(client, mfa_token, **proof)
        assert resp.status_code == 401 and _err(resp) == "authentication-required"


def test_exactly_one_proof_is_required(env):
    client, app = env
    _enroll(client, _user(client, app))
    mfa_token = _login(client).json()["mfa_token"]
    assert _mfa_login(client, mfa_token).status_code == 422
    assert _mfa_login(client, mfa_token, code="123456",
                      recovery_code="aaaaa-bbbbb").status_code == 422


def test_an_mfa_token_completes_one_sign_in_only(env):
    client, app = env
    secret, _ = _enroll(client, _user(client, app))
    mfa_token = _login(client).json()["mfa_token"]
    assert _mfa_login(client, mfa_token, code=_code(secret, 1)).status_code == 200
    assert _mfa_login(client, mfa_token, code=_code(secret, 1)).status_code == 401


def test_recovery_codes_work_once(env):
    client, app = env
    _, codes = _enroll(client, _user(client, app))
    first = _mfa_login(client, _login(client).json()["mfa_token"], recovery_code=codes[0].upper())
    again = _mfa_login(client, _login(client).json()["mfa_token"], recovery_code=codes[0])
    assert first.status_code == 200 and again.status_code == 401


def test_failures_are_capped_per_account(env):
    """After 5 wrong codes even the right one is refused for a while."""
    client, app = env
    secret, _ = _enroll(client, _user(client, app))
    for _ in range(5):
        _mfa_login(client, _login(client).json()["mfa_token"], code="000000")
    resp = _mfa_login(client, _login(client).json()["mfa_token"], code=_code(secret, 1))
    assert resp.status_code == 401


def test_failures_are_capped_per_day(env):
    """Besides 5 per 15 minutes, at most 20 failures a day: spreading guesses
    out does not buy an attacker who knows the password more of them."""
    client, app = env
    secret, _ = _enroll(client, _user(client, app))
    store = app.state.account_store
    subject = f"user:{store.get_by_username('ayse').id}"
    now = int(time.time())
    store._run(lambda c: c.executemany(
        "INSERT INTO mfa_failures (subject, at) VALUES (?, ?)",
        [(subject, now - 3600 - 60 * i) for i in range(20)],   # all older than 15 min
    ))
    resp = _mfa_login(client, _login(client).json()["mfa_token"], code=_code(secret, 1))
    assert resp.status_code == 401


def test_throttling_is_audited_once(env):
    client, app = env
    _enroll(client, _user(client, app))
    for _ in range(7):
        _mfa_login(client, _login(client).json()["mfa_token"], code="000000")
    actions = [e.action for e in app.state.account_store.list_audit()[0]]
    assert actions.count("mfa-throttled") == 1


def test_a_password_change_voids_a_pending_mfa_token(env):
    client, app = env
    secret, _ = _enroll(client, _user(client, app))
    mfa_token = _login(client).json()["mfa_token"]
    store = app.state.account_store
    record = store.get_by_username("ayse")
    store.upgrade_password_hash(record.id, record.password_hash, hash_password("Other-Pass-12345"))
    assert _mfa_login(client, mfa_token, code=_code(secret, 1)).status_code == 401


# --- admin policy ---------------------------------------------------------------------

def test_admin_without_mfa_is_sent_to_set_it_up(env):
    client, app = env
    headers = _user(client, app, "boss", role="admin")
    resp = client.get(_ADMIN_USERS, headers=headers)
    assert resp.status_code == 403 and _err(resp) == "mfa-required"
    assert client.post(f"{_MFA}/setup", headers=headers, json={"password": _PASSWORD}).status_code == 200


def test_admin_session_that_passed_mfa_reaches_admin_routes(env):
    client, app = env
    secret, _ = _enroll(client, _user(client, app, "boss", role="admin"))
    headers = _signed_in_with_mfa(client, secret, "boss")
    assert client.get(_ADMIN_USERS, headers=headers).status_code == 200


def test_session_from_before_enrollment_still_needs_a_new_sign_in(env):
    client, app = env
    headers = _user(client, app, "boss", role="admin")
    _enroll(client, headers)
    resp = client.get(_ADMIN_USERS, headers=headers)
    assert resp.status_code == 403 and _err(resp) == "mfa-required"


def test_refreshed_sessions_keep_their_second_factor(env):
    client, app = env
    secret, _ = _enroll(client, _user(client, app, "boss", role="admin"))
    _signed_in_with_mfa(client, secret, "boss")
    refreshed = client.post(f"{_AUTH}/refresh",
                            headers={"X-CSRF-Token": client.cookies.get("ioc_csrf_token")})
    assert refreshed.status_code == 200
    headers = _bearer(refreshed.json()["access_token"])
    assert client.get(_ADMIN_USERS, headers=headers).status_code == 200


def test_policy_off_lets_admins_in_without_mfa(tmp_path, admin_hash):
    client, app = _build(tmp_path, admin_hash, require_admin_mfa=False)
    headers = _user(client, app, "boss", role="admin")
    assert client.get(_ADMIN_USERS, headers=headers).status_code == 200


def test_policy_does_not_touch_non_admin_users(env):
    client, app = env
    headers = _user(client, app)
    assert client.get(f"{_AUTH}/me", headers=headers).status_code == 200
    assert client.get("/api/v1/cache", headers=headers).status_code == 200


# --- env bootstrap admin ---------------------------------------------------------------

def test_bootstrap_admin_without_a_secret_is_refused_admin_routes(env):
    client, _ = env
    headers = _bearer(_login(client, "admin", _ADMIN_PASS).json()["access_token"])
    resp = client.get(_ADMIN_USERS, headers=headers)
    assert resp.status_code == 403 and _err(resp) == "mfa-required"


def test_bootstrap_admin_signs_in_with_its_env_secret(tmp_path, admin_hash):
    client, _ = _build(tmp_path, admin_hash, bootstrap_secret=_BOOTSTRAP_SECRET)
    challenge = _login(client, "admin", _ADMIN_PASS)
    assert challenge.json()["mfa_required"] is True
    code = _code(_BOOTSTRAP_SECRET)
    resp = _mfa_login(client, challenge.json()["mfa_token"], code=code)
    assert resp.status_code == 200
    headers = _bearer(resp.json()["access_token"])
    assert client.get(_ADMIN_USERS, headers=headers).status_code == 200
    replay = _mfa_login(client, _login(client, "admin", _ADMIN_PASS).json()["mfa_token"], code=code)
    assert replay.status_code == 401


def test_an_invalid_bootstrap_secret_is_treated_as_none(tmp_path, admin_hash):
    client, _ = _build(tmp_path, admin_hash, bootstrap_secret="too-short")
    body = _login(client, "admin", _ADMIN_PASS).json()
    assert "access_token" in body
    assert client.get(_ADMIN_USERS, headers=_bearer(body["access_token"])).status_code == 403


# --- rate limiting --------------------------------------------------------------------

@pytest.mark.parametrize("method, path, bucket", [
    ("POST", "/api/v1/auth/login/mfa", "auth_code"),
    ("POST", "/api/v1/me/mfa/activate", "auth_code"),
    ("POST", "/api/v1/me/mfa/disable", "auth_login"),   # checks the password
    ("POST", "/api/v1/me/mfa/setup", "auth_login"),     # checks the password
])
def test_second_factor_routes_share_the_guessing_budgets(method, path, bucket):
    from ioc_enricher.web.api.middleware.rate_limit import _classify

    assert _classify(path, method, "/api/v1") == bucket


def test_a_browser_becomes_known_only_after_the_second_factor(env):
    from ioc_enricher.web.api.security.device_cookie import DEVICE_COOKIE_NAME
    client, app = env
    secret, _recovery = _enroll(client, _user(client, app))
    client.cookies.clear()
    challenge = _login(client)
    assert DEVICE_COOKIE_NAME not in " ".join(challenge.headers.get_list("set-cookie"))
    done = _mfa_login(client, challenge.json()["mfa_token"], code=_code(secret, 1))
    assert done.status_code == 200
    assert DEVICE_COOKIE_NAME in " ".join(done.headers.get_list("set-cookie"))
