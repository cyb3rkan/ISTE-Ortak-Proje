"""
The invalid-auth audit line carries the same client-IP pseudonym (HMAC) as
the access log — never the raw address.
"""
from __future__ import annotations

import logging

from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.settings import WebSettings

_KEY = "k" * 8 + "Zq7#mN2$vB9!xR4@wL6^"


def test_invalid_api_key_log_has_no_raw_ip(caplog) -> None:
    app = create_app(WebSettings(
        auth_enabled=True, api_keys=["Xy7#Qp2!Lm9$Vb4@Nr6^Tk8&Wd3*Hs5%"],
        rate_limit_enabled=False, access_log_ip_key=_KEY,
    ))
    client = TestClient(app)
    with caplog.at_level(logging.WARNING, logger="ioc_enricher.web.auth"):
        r = client.get("/api/v1/providers", headers={"X-API-Key": "wrong-key-value-123456"})
    assert r.status_code == 403
    lines = [rec.getMessage() for rec in caplog.records if "invalid-auth-attempt" in rec.getMessage()]
    assert lines, "audit line missing"
    assert "testclient" not in lines[0]
    assert "client=" in lines[0]
