"""
End-to-end tests for the account endpoints (docs/tr/security/accounts-api-contract.md):
registration, e-mail verification, login for database users, password
reset — plus the guarantees that matter for security: a public registration
never gets more than the ``user`` role, e-mail existence does not leak, an
unconfigured mailer is never reported as "sent", codes never reach a log or
a response, and the env bootstrap admin keeps working unchanged.
"""
from __future__ import annotations

import logging
import re
import secrets
from typing import List, Tuple

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.settings import WebSettings

from ..conftest import FakeService

_JWT_SECRET = secrets.token_hex(32)
_ADMIN_USER = "admin"
_ADMIN_PASS = "AdminStrongPass123"
_PASSWORD = "Correct-Horse-Battery-9"
_NEW_PASSWORD = "Another-Long-Passphrase-7"
_PREFIX = "/api/v1/auth"


class FakeMailer:
    """Captures messages instead of sending them."""

    def __init__(self, configured: bool = True) -> None:
        self.configured = configured
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_ADMIN_PASS)


def _build(
    tmp_path,
    admin_hash,
    *,
    registration_enabled: bool = True,
    mailer_configured: bool = True,
    with_db: bool = True,
) -> Tuple[TestClient, FakeMailer]:
    settings = WebSettings(
        # Admin MFA has its own tests (test_admin_mfa_api); off here.
        require_admin_mfa=False,
        user_auth_enabled=True,
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username=_ADMIN_USER,
        bootstrap_admin_password_hash=admin_hash,
        registration_enabled=registration_enabled,
        accounts_db_path=str(tmp_path / "accounts.db") if with_db else None,
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    fake = FakeService()
    app.dependency_overrides[get_enrichment_service] = lambda: fake
    mailer = FakeMailer(configured=mailer_configured)
    app.state.mailer = mailer
    return TestClient(app, raise_server_exceptions=False), mailer


@pytest.fixture()
def client_and_mailer(tmp_path, admin_hash):
    return _build(tmp_path, admin_hash)


def _register(client, username="ayse", email="ayse@example.com", password=_PASSWORD, **extra):
    body = {"username": username, "email": email, "password": password, **extra}
    return client.post(f"{_PREFIX}/register", json=body)


def _code_from(mailer: FakeMailer, to: str) -> str:
    for addr, _subject, body in reversed(mailer.sent):
        if addr == to:
            match = re.search(r"\b(\d{8})\b", body)
            if match:
                return match.group(1)
    raise AssertionError("no code mailed")


def _err(resp) -> str:
    return resp.json()["type"].rsplit("/", 1)[-1]


def _verified_user(client, mailer, username="ayse", email="ayse@example.com"):
    assert _register(client, username, email).status_code == 202
    code = _code_from(mailer, email)
    resp = client.post(f"{_PREFIX}/verify-email", json={"email": email, "code": code})
    assert resp.status_code == 200, resp.text


# --- registration --------------------------------------------------------------

def test_registration_status_endpoint(client_and_mailer):
    client, _ = client_and_mailer
    resp = client.get(f"{_PREFIX}/registration")
    assert resp.status_code == 200
    assert resp.json() == {"registration_enabled": True, "email_delivery": "configured"}


def test_register_creates_pending_user_and_mails_code(client_and_mailer):
    client, mailer = client_and_mailer
    resp = _register(client)
    assert resp.status_code == 202
    assert resp.json() == {"status": "verification_pending", "email_delivery": "configured"}
    assert len(mailer.sent) == 1
    code = _code_from(mailer, "ayse@example.com")
    # The code is never echoed back in the response.
    assert code not in resp.text


@pytest.mark.parametrize("role", ["admin", "analyst", "user"])
def test_register_rejects_role_field(client_and_mailer, role):
    client, mailer = client_and_mailer
    resp = _register(client, role=role)
    assert resp.status_code == 422
    assert mailer.sent == []


def test_registered_user_gets_user_role(client_and_mailer):
    client, mailer = client_and_mailer
    _verified_user(client, mailer)
    resp = client.post(f"{_PREFIX}/login", json={"username": "ayse", "password": _PASSWORD})
    assert resp.status_code == 200
    user = resp.json()["user"]
    assert user == {
        "username": "ayse", "role": "user",
        "email": "ayse@example.com", "email_verified": True,
    }


def test_register_username_taken(client_and_mailer):
    client, _ = client_and_mailer
    assert _register(client).status_code == 202
    resp = _register(client, username="AYSE", email="other@example.com")
    assert resp.status_code == 409
    assert _err(resp) == "username-taken"


def test_register_bootstrap_username_reserved(client_and_mailer):
    client, _ = client_and_mailer
    resp = _register(client, username="Admin", email="x@example.com")
    assert resp.status_code == 409
    assert _err(resp) == "username-taken"


def test_register_existing_email_same_response_no_new_account(client_and_mailer):
    client, mailer = client_and_mailer
    first = _register(client)
    second = _register(client, username="mallory", email="AYSE@example.com")
    assert second.status_code == first.status_code == 202
    assert second.json() == first.json()
    # The owner is notified, but no code for a second account is created.
    assert len(mailer.sent) == 2
    assert not re.search(r"\b\d{8}\b", mailer.sent[1][2])
    resp = client.post(f"{_PREFIX}/login", json={"username": "mallory", "password": _PASSWORD})
    assert resp.status_code == 401


def test_duplicate_registration_notice_is_sent_once_a_day(client_and_mailer):
    """Re-registering a known address cannot be used to flood its owner."""
    client, mailer = client_and_mailer
    assert _register(client).status_code == 202
    for n in range(4):
        resp = _register(client, username=f"probe{n}", email="ayse@example.com")
        assert resp.status_code == 202
    notices = [m for m in mailer.sent if m[0] == "ayse@example.com" and "kayıt denemesi" in m[1]]
    assert len(notices) == 1


def test_username_retry_does_not_reveal_whether_an_email_is_registered(client_and_mailer):
    """
    The two-step probe: register (fresh username, target e-mail), then retry
    the username with another e-mail. It answers the same whether or not the
    target e-mail already had an account.
    """
    client, _ = client_and_mailer
    assert _register(client).status_code == 202          # ayse@example.com is registered

    def probe(username: str, target: str) -> tuple:
        first = _register(client, username=username, email=target)
        retry = _register(client, username=username, email=f"{username}-2@example.com")
        kind = _err(retry) if retry.status_code >= 400 else None
        return first.status_code, first.json(), retry.status_code, kind

    registered = probe("probe1", "ayse@example.com")
    unknown = probe("probe2", "nobody@example.com")
    assert registered == unknown
    assert registered[2] == 409


@pytest.mark.parametrize(
    "username,email,password",
    [
        ("ab", "a@example.com", _PASSWORD),                  # username too short
        ("bad name", "a@example.com", _PASSWORD),            # space
        ("-lead", "a@example.com", _PASSWORD),               # bad first char
        ("okname", "not-an-email", _PASSWORD),               # email
        ("okname", "a@example.com\r\nBcc: x@y.z", _PASSWORD),  # header injection
        ("okname", "a@example.com", "short-1"),              # too short
        ("okname", "a@example.com", "x" * 129),              # too long
        ("okname", "a@example.com", "okname-is-my-password"),  # contains username
        ("okname", "secretlocal@example.com", "my-secretlocal-pw"),  # email local part
        ("okname", "a@example.com", " " * 14),               # whitespace only
    ],
)
def test_register_validation(client_and_mailer, username, email, password):
    client, mailer = client_and_mailer
    resp = _register(client, username, email, password)
    assert resp.status_code == 422
    assert _err(resp) == "request-validation"
    assert password not in resp.text
    assert mailer.sent == []


def test_register_disabled_returns_404(tmp_path, admin_hash):
    client, _ = _build(tmp_path, admin_hash, registration_enabled=False)
    assert _register(client).status_code == 404
    assert client.get(f"{_PREFIX}/registration").json()["registration_enabled"] is False


def test_register_without_database_is_unavailable(tmp_path, admin_hash):
    client, _ = _build(tmp_path, admin_hash, with_db=False)
    resp = _register(client)
    assert resp.status_code == 503
    assert client.get(f"{_PREFIX}/registration").json()["registration_enabled"] is False


# --- unconfigured mailer: honest status ------------------------------------------

def test_unconfigured_mailer_is_reported_honestly(tmp_path, admin_hash):
    client, mailer = _build(tmp_path, admin_hash, mailer_configured=False)
    assert client.get(f"{_PREFIX}/registration").json()["email_delivery"] == "not_configured"
    resp = _register(client)
    assert resp.status_code == 202
    assert resp.json() == {"status": "verification_pending", "email_delivery": "not_configured"}
    assert mailer.sent == []
    # Not verified: login is refused after a correct password.
    resp = client.post(f"{_PREFIX}/login", json={"username": "ayse", "password": _PASSWORD})
    assert resp.status_code == 403
    assert _err(resp) == "email-not-verified"
    resp = client.post(f"{_PREFIX}/forgot-password", json={"email": "ayse@example.com"})
    assert resp.json() == {"status": "accepted", "email_delivery": "not_configured"}


# --- verification ------------------------------------------------------------------

def test_login_before_verification_is_403(client_and_mailer):
    client, _ = client_and_mailer
    _register(client)
    resp = client.post(f"{_PREFIX}/login", json={"username": "ayse", "password": _PASSWORD})
    assert resp.status_code == 403
    assert _err(resp) == "email-not-verified"
    assert "access_token" not in resp.text


def test_unverified_wrong_password_is_generic_401(client_and_mailer):
    client, _ = client_and_mailer
    _register(client)
    resp = client.post(f"{_PREFIX}/login", json={"username": "ayse", "password": "wrong-password-123"})
    assert resp.status_code == 401


def test_verify_wrong_code_is_400(client_and_mailer):
    client, mailer = client_and_mailer
    _register(client)
    good = _code_from(mailer, "ayse@example.com")
    bad = "00000000" if good != "00000000" else "11111111"
    resp = client.post(f"{_PREFIX}/verify-email", json={"email": "ayse@example.com", "code": bad})
    assert resp.status_code == 400
    assert _err(resp) == "invalid-code"


def test_verify_unknown_email_same_400(client_and_mailer):
    client, _ = client_and_mailer
    resp = client.post(f"{_PREFIX}/verify-email", json={"email": "nobody@example.com", "code": "12345678"})
    assert resp.status_code == 400
    assert _err(resp) == "invalid-code"


@pytest.mark.parametrize("code", ["123456", "1234567", "123456789", "abcdefgh", "1234 678"])
def test_verify_code_format(client_and_mailer, code):
    client, _ = client_and_mailer
    resp = client.post(f"{_PREFIX}/verify-email", json={"email": "a@example.com", "code": code})
    assert resp.status_code == 422


def test_verify_attempt_limit(client_and_mailer):
    client, mailer = client_and_mailer
    _register(client)
    good = _code_from(mailer, "ayse@example.com")
    bad = "00000000" if good != "00000000" else "11111111"
    for _ in range(5):
        client.post(f"{_PREFIX}/verify-email", json={"email": "ayse@example.com", "code": bad})
    resp = client.post(f"{_PREFIX}/verify-email", json={"email": "ayse@example.com", "code": good})
    assert resp.status_code == 400


def test_resend_verification_is_uniform(client_and_mailer):
    client, mailer = client_and_mailer
    _register(client)
    known = client.post(f"{_PREFIX}/resend-verification", json={"email": "ayse@example.com"})
    unknown = client.post(f"{_PREFIX}/resend-verification", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json() == {"status": "accepted", "email_delivery": "configured"}
    # Within the cooldown no second code is issued.
    assert len(mailer.sent) == 1


def test_resend_for_verified_user_sends_nothing(client_and_mailer):
    client, mailer = client_and_mailer
    _verified_user(client, mailer)
    before = len(mailer.sent)
    resp = client.post(f"{_PREFIX}/resend-verification", json={"email": "ayse@example.com"})
    assert resp.status_code == 202
    assert len(mailer.sent) == before


# --- login / sessions for database users -------------------------------------------

def test_login_with_email_identifier(client_and_mailer):
    client, mailer = client_and_mailer
    _verified_user(client, mailer)
    resp = client.post(f"{_PREFIX}/login", json={"username": "AYSE@example.com", "password": _PASSWORD})
    assert resp.status_code == 200
    assert resp.json()["user"]["username"] == "ayse"


def test_db_user_can_use_protected_routes_but_not_admin(client_and_mailer):
    client, mailer = client_and_mailer
    _verified_user(client, mailer)
    token = client.post(
        f"{_PREFIX}/login", json={"username": "ayse", "password": _PASSWORD}
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    me = client.get(f"{_PREFIX}/me", headers=headers)
    assert me.status_code == 200 and me.json()["role"] == "user"
    assert client.get("/api/v1/providers", headers=headers).status_code == 200
    assert client.delete("/api/v1/cache?confirm=true", headers=headers).status_code == 403


def test_db_user_refresh_rotates(client_and_mailer):
    client, mailer = client_and_mailer
    _verified_user(client, mailer)
    client.post(f"{_PREFIX}/login", json={"username": "ayse", "password": _PASSWORD})
    csrf = client.cookies.get("ioc_csrf_token")
    resp = client.post(f"{_PREFIX}/refresh", headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 200
    assert resp.json()["user"]["role"] == "user"


# --- password reset -----------------------------------------------------------------

def test_forgot_password_uniform(client_and_mailer):
    client, mailer = client_and_mailer
    _verified_user(client, mailer)
    before = len(mailer.sent)
    known = client.post(f"{_PREFIX}/forgot-password", json={"email": "ayse@example.com"})
    unknown = client.post(f"{_PREFIX}/forgot-password", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    assert len(mailer.sent) == before + 1


def test_reset_password_flow_ends_old_sessions(client_and_mailer):
    client, mailer = client_and_mailer
    _verified_user(client, mailer)
    old_token = client.post(
        f"{_PREFIX}/login", json={"username": "ayse", "password": _PASSWORD}
    ).json()["access_token"]
    client.post(f"{_PREFIX}/forgot-password", json={"email": "ayse@example.com"})
    code = _code_from(mailer, "ayse@example.com")
    resp = client.post(
        f"{_PREFIX}/reset-password",
        json={"email": "ayse@example.com", "code": code, "new_password": _NEW_PASSWORD},
    )
    assert resp.status_code == 200
    assert resp.json() == {"password_reset": True}
    assert client.get(f"{_PREFIX}/me", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401
    assert client.post(f"{_PREFIX}/login", json={"username": "ayse", "password": _PASSWORD}).status_code == 401
    assert client.post(f"{_PREFIX}/login", json={"username": "ayse", "password": _NEW_PASSWORD}).status_code == 200


def test_reset_password_verifies_unverified_email(tmp_path, admin_hash):
    client, mailer = _build(tmp_path, admin_hash)
    _register(client)
    client.post(f"{_PREFIX}/forgot-password", json={"email": "ayse@example.com"})
    code = _code_from(mailer, "ayse@example.com")
    resp = client.post(
        f"{_PREFIX}/reset-password",
        json={"email": "ayse@example.com", "code": code, "new_password": _NEW_PASSWORD},
    )
    assert resp.status_code == 200
    assert client.post(f"{_PREFIX}/login", json={"username": "ayse", "password": _NEW_PASSWORD}).status_code == 200


def test_reset_password_bad_code(client_and_mailer):
    client, mailer = client_and_mailer
    _verified_user(client, mailer)
    resp = client.post(
        f"{_PREFIX}/reset-password",
        json={"email": "ayse@example.com", "code": "99999999", "new_password": _NEW_PASSWORD},
    )
    assert resp.status_code == 400
    assert _err(resp) == "invalid-code"


def test_verification_code_cannot_reset_password(client_and_mailer):
    client, mailer = client_and_mailer
    _register(client)
    code = _code_from(mailer, "ayse@example.com")
    resp = client.post(
        f"{_PREFIX}/reset-password",
        json={"email": "ayse@example.com", "code": code, "new_password": _NEW_PASSWORD},
    )
    assert resp.status_code == 400


def test_reset_password_weak_new_password(client_and_mailer):
    client, _ = client_and_mailer
    resp = client.post(
        f"{_PREFIX}/reset-password",
        json={"email": "ayse@example.com", "code": "12345678", "new_password": "short"},
    )
    assert resp.status_code == 422


def test_bootstrap_admin_cannot_use_forgot_password(client_and_mailer):
    client, mailer = client_and_mailer
    resp = client.post(f"{_PREFIX}/forgot-password", json={"email": "admin@example.com"})
    assert resp.status_code == 202
    assert mailer.sent == []


# --- bootstrap admin is unchanged ----------------------------------------------------

def test_bootstrap_admin_login_unchanged(client_and_mailer):
    client, _ = client_and_mailer
    resp = client.post(f"{_PREFIX}/login", json={"username": _ADMIN_USER, "password": _ADMIN_PASS})
    assert resp.status_code == 200
    assert resp.json()["user"] == {
        "username": _ADMIN_USER, "role": "admin", "admin_level": "system",
    }
    token = resp.json()["access_token"]
    assert client.delete("/api/v1/cache?confirm=true", headers={"Authorization": f"Bearer {token}"}).status_code == 200


# --- hygiene ---------------------------------------------------------------------------

def test_codes_and_passwords_never_logged(client_and_mailer, caplog):
    client, mailer = client_and_mailer
    caplog.set_level(logging.DEBUG)
    _verified_user(client, mailer)
    client.post(f"{_PREFIX}/forgot-password", json={"email": "ayse@example.com"})
    code = _code_from(mailer, "ayse@example.com")
    client.post(
        f"{_PREFIX}/reset-password",
        json={"email": "ayse@example.com", "code": code, "new_password": _NEW_PASSWORD},
    )
    text = caplog.text
    assert _PASSWORD not in text and _NEW_PASSWORD not in text
    for _to, _subject, body in mailer.sent:
        for found in re.findall(r"\b\d{8}\b", body):
            assert found not in text


def test_mailer_failure_does_not_break_registration(tmp_path, admin_hash):
    client, mailer = _build(tmp_path, admin_hash)

    def boom(*_a, **_k):
        raise OSError("smtp down")

    mailer.send = boom
    resp = _register(client)
    assert resp.status_code == 202


def test_codes_are_eight_digits(client_and_mailer):
    """8 digits: with at most 50 guesses per purpose per day (10 codes x 5),
    guessing stays ~1e-6/day without any account lockout."""
    client, mailer = client_and_mailer
    _register(client)
    assert re.fullmatch(r"\d{8}", _code_from(mailer, "ayse@example.com"))
