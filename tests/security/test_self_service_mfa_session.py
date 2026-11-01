"""
A password change keeps this device's second factor.

An admin who signed in with MFA changes their password at ``/me/password``:
every other session ends, and this device continues on fresh tokens. Those
tokens must still say the session passed MFA, or the admin is thrown out of
the admin routes right after changing the password.
"""
from __future__ import annotations

import secrets
import time

from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.security import totp
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.api.security.provider_key_vault import generate_key
from ioc_enricher.web.settings import WebSettings

_PW = "Kirmizi.Elma!Agac9"
_NEW_PW = "Deniz-Kenari.Kahve42"


def test_password_change_keeps_mfa_session(tmp_path) -> None:
    app = create_app(WebSettings(
        user_auth_enabled=True, jwt_secret_key=secrets.token_hex(32), rate_limit_enabled=False,
        accounts_db_path=str(tmp_path / "accounts.db"),
        provider_key_encryption_key=generate_key(), require_admin_mfa=True,
    ))
    client = TestClient(app, raise_server_exceptions=False)
    store, vault = app.state.account_store, app.state.provider_key_vault

    rec = store.create_user(username="yonetici", email="yonetici@example.com",
                            password_hash=hash_password(_PW), role="admin")
    with store._connect(create=False) as conn:
        conn.execute("UPDATE users SET email_verified_at = 1 WHERE id = ?", (rec.id,))
    secret = totp.generate_secret()
    store.mfa_begin(rec.id, *vault.encrypt_mfa_secret(rec.id, secret))
    assert store.mfa_activate(rec.id, int(time.time()) // totp.STEP_SECONDS - 5, [])

    first = client.post("/api/v1/auth/login", json={"username": "yonetici", "password": _PW})
    assert first.status_code == 200 and first.json()["mfa_required"] is True
    second = client.post("/api/v1/auth/login/mfa", json={
        "mfa_token": first.json()["mfa_token"], "code": totp.code_at(secret, time.time()),
    })
    assert second.status_code == 200, second.text
    token = second.json()["access_token"]
    assert client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {token}"}).status_code == 200

    changed = client.post("/api/v1/me/password", headers={"Authorization": f"Bearer {token}"},
                          json={"current_password": _PW, "new_password": _NEW_PW})
    assert changed.status_code == 200, changed.text
    fresh = changed.json()["access_token"]
    assert client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {fresh}"}).status_code == 200
