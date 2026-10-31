"""
Secure defaults for the account layer: registration off, an unconfigured
or unsafe SMTP setup is reported as not configured, the SMTP password never
reaches repr(), and the new account routes are rate limited.
"""
from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.utils.config import Config
from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.middleware.rate_limit import _classify
from ioc_enricher.web.api.security.mailer import DisabledMailer, SmtpMailer, build_mailer
from ioc_enricher.web.settings import WebSettings, load_settings

_SMTP_PASSWORD = "smtp-" + secrets.token_urlsafe(16)


def test_registration_disabled_by_default(monkeypatch):
    monkeypatch.delenv("IOC_WEB_REGISTRATION_ENABLED", raising=False)
    monkeypatch.delenv("IOC_WEB_ACCOUNTS_DB_PATH", raising=False)
    settings = load_settings()
    assert settings.registration_enabled is False
    assert settings.accounts_db_path == str(Config.DATA_DIR / "accounts.db")


def test_accounts_db_path_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("IOC_WEB_ACCOUNTS_DB_PATH", str(tmp_path / "x.db"))
    assert load_settings().accounts_db_path == str(tmp_path / "x.db")


def test_smtp_password_not_in_settings_repr():
    settings = WebSettings(smtp_password=_SMTP_PASSWORD)
    assert _SMTP_PASSWORD not in repr(settings)


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"smtp_host": "smtp.example.com"},
        {"smtp_from": "noreply@example.com"},
        {"smtp_host": "smtp.example.com", "smtp_from": "noreply@example.com",
         "smtp_security": "bogus"},
        # Credentials over plain SMTP are refused outside debug.
        {"smtp_host": "smtp.example.com", "smtp_from": "noreply@example.com",
         "smtp_security": "none", "smtp_username": "u", "smtp_password": _SMTP_PASSWORD},
    ],
)
def test_unconfigured_or_unsafe_smtp_is_disabled(kwargs):
    mailer = build_mailer(WebSettings(**kwargs))
    assert isinstance(mailer, DisabledMailer)
    assert mailer.configured is False
    with pytest.raises(RuntimeError):
        mailer.send("a@example.com", "s", "b")


def test_configured_smtp_hides_password():
    mailer = build_mailer(WebSettings(
        smtp_host="smtp.example.com", smtp_from="noreply@example.com",
        smtp_username="u", smtp_password=_SMTP_PASSWORD,
    ))
    assert isinstance(mailer, SmtpMailer) and mailer.configured
    assert _SMTP_PASSWORD not in repr(mailer)


@pytest.mark.parametrize(
    "path,key",
    [
        ("/api/v1/auth/register", "auth_account"),
        ("/api/v1/auth/resend-verification", "auth_account"),
        ("/api/v1/auth/forgot-password/", "auth_account"),
        ("/api/v1/auth/verify-email", "auth_code"),
        ("/api/v1/auth/reset-password", "auth_code"),
    ],
)
def test_account_routes_are_rate_limited(path, key):
    assert _classify(path, "POST", "/api/v1") == key


def test_register_rate_limit_enforced(tmp_path):
    settings = WebSettings(
        user_auth_enabled=True,
        jwt_secret_key=secrets.token_hex(32),
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        rate_limit_enabled=True,
        account_rate_limit_per_minute=2,
    )
    client = TestClient(create_app(settings), raise_server_exceptions=False)
    codes = [
        client.post("/api/v1/auth/forgot-password", json={"email": "a@example.com"}).status_code
        for _ in range(3)
    ]
    assert codes == [202, 202, 429]


def test_accounts_routes_404_when_user_auth_disabled(tmp_path):
    client = TestClient(create_app(WebSettings(
        registration_enabled=True, accounts_db_path=str(tmp_path / "a.db"),
        auth_enabled=True, api_keys=["k-" + secrets.token_urlsafe(32)],
        rate_limit_enabled=False,
    )), raise_server_exceptions=False)
    assert client.get("/api/v1/auth/registration").status_code == 404
    assert client.post("/api/v1/auth/forgot-password", json={"email": "a@example.com"}).status_code == 404
    assert not (tmp_path / "a.db").exists()


class _FakeSMTP:
    instances: list = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.calls: list = []
        _FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append(("login", user))

    def send_message(self, message):
        self.calls.append(("send", message["To"], message["Subject"]))


@pytest.mark.parametrize("security,cls_name", [("starttls", "SMTP"), ("ssl", "SMTP_SSL")])
def test_smtp_mailer_sends_over_tls(monkeypatch, security, cls_name):
    import ioc_enricher.web.api.security.mailer as mailer_mod

    _FakeSMTP.instances.clear()
    monkeypatch.setattr(mailer_mod.smtplib, cls_name, _FakeSMTP)
    mailer = build_mailer(WebSettings(
        smtp_host="smtp.example.com", smtp_port=2525, smtp_from="noreply@example.com",
        smtp_username="u", smtp_password=_SMTP_PASSWORD, smtp_security=security,
        smtp_timeout_seconds=3.0,
    ))
    mailer.send("ayse@example.com", "Konu", "Gövde")
    (smtp,) = _FakeSMTP.instances
    assert (smtp.host, smtp.port, smtp.timeout) == ("smtp.example.com", 2525, 3.0)
    expected = (["starttls"] if security == "starttls" else []) + [
        ("login", "u"), ("send", "ayse@example.com", "Konu"),
    ]
    assert smtp.calls == expected


def test_smtp_mailer_rejects_header_injection(monkeypatch):
    import ioc_enricher.web.api.security.mailer as mailer_mod

    monkeypatch.setattr(mailer_mod.smtplib, "SMTP", _FakeSMTP)
    mailer = build_mailer(WebSettings(
        smtp_host="smtp.example.com", smtp_from="noreply@example.com",
    ))
    with pytest.raises(ValueError):
        mailer.send("a@example.com\r\nBcc: x@evil.test", "s", "b")


@pytest.mark.parametrize("host", ["smtp.example.com", "10.0.0.5", "mail.internal"])
def test_plaintext_smtp_to_a_remote_host_is_refused_outside_debug(host):
    # Codes would cross the network in clear text even without credentials.
    mailer = build_mailer(WebSettings(smtp_host=host, smtp_from="noreply@example.com", smtp_security="none"))
    assert isinstance(mailer, DisabledMailer)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "host.docker.internal"])
def test_plaintext_smtp_to_a_local_test_inbox_is_allowed(host):
    mailer = build_mailer(WebSettings(smtp_host=host, smtp_from="noreply@example.com", smtp_security="none"))
    assert isinstance(mailer, SmtpMailer)


def test_plaintext_smtp_to_a_remote_host_is_allowed_in_debug():
    mailer = build_mailer(WebSettings(
        debug=True, smtp_host="smtp.example.com", smtp_from="noreply@example.com", smtp_security="none",
    ))
    assert isinstance(mailer, SmtpMailer)
