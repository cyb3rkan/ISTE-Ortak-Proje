"""
A saved report is readable only by the principal that created it.

Before the fix ``GET /reports/{id}`` served any report to any authenticated
caller holding its id. Reports are now bound to their creator (a user account,
the bootstrap admin, or the API-key client) and anyone else gets the same 404
as for a report that does not exist. Fake data and temporary directories only.
"""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from typing import Dict, List, Tuple

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import EnrichmentResult, RiskLevel, RiskScore, ScoreBreakdown
from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.provider_credentials import (
    EnrichmentCredentials,
    enrichment_credentials,
)
from ioc_enricher.web.api.security.auth import Principal
from ioc_enricher.web.api.security.user_auth import require_api_key_or_user
from ioc_enricher.web.api.security.password import hash_password
from ioc_enricher.web.report_store import ReportStore
from ioc_enricher.web.schemas import EnrichRequest
from ioc_enricher.web.service import EnrichmentService
from ioc_enricher.web.settings import WebSettings

_JWT_SECRET = secrets.token_hex(32)
_ADMIN_PASS = "AdminStrongPass123"
_PASSWORD = "Correct-Horse-Battery-9"
_API_KEY = "api-" + secrets.token_urlsafe(32)
_AUTH = "/api/v1/auth"
_IOC = "203.0.113.7"


class _Enricher:
    def enrich(self, raw_ioc, save_report=None, use_cache=True, **_own_keys):
        return EnrichmentResult(
            ioc=raw_ioc,
            ioc_type=IOCType.IPV4,
            provider_results={},
            risk_score=RiskScore(score=5, level=RiskLevel.LOW, breakdown=ScoreBreakdown(),
                                 reasons=[], active_data_points=[], detection_confidence=0.1),
            execution_time=0.1,
            timestamp=datetime(2026, 11, 1, tzinfo=timezone.utc),
        )


def _any_principal_may_enrich(
    principal: Principal = Depends(require_api_key_or_user),
) -> EnrichmentCredentials:
    # Ownership is the subject here, not provider keys (strict own-key mode is
    # covered by test_provider_key_gate.py): every principal enriches, each
    # in its own cache namespace.
    return EnrichmentCredentials(None, f"test-{principal.subject}")


class _Mailer:
    configured = True

    def __init__(self) -> None:
        self.sent: List[Tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


@pytest.fixture(scope="module")
def admin_hash() -> str:
    return hash_password(_ADMIN_PASS)


@pytest.fixture()
def client(tmp_path, admin_hash) -> TestClient:
    settings = WebSettings(
        user_auth_enabled=True,
        auth_enabled=True,
        api_keys=[_API_KEY],
        jwt_secret_key=_JWT_SECRET,
        bootstrap_admin_username="admin",
        bootstrap_admin_password_hash=admin_hash,
        registration_enabled=True,
        accounts_db_path=str(tmp_path / "accounts.db"),
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    service = EnrichmentService(
        enricher=_Enricher(), report_store=ReportStore(base_dir=tmp_path / "reports")
    )
    app.dependency_overrides[get_enrichment_service] = lambda: service
    app.dependency_overrides[enrichment_credentials] = _any_principal_may_enrich
    app.state.mailer = _Mailer()
    return TestClient(app, raise_server_exceptions=False)


def _user(client: TestClient, username: str) -> Dict[str, str]:
    email = f"{username}@example.com"
    client.post(f"{_AUTH}/register",
                json={"username": username, "email": email, "password": _PASSWORD})
    body = [m for m in client.app.state.mailer.sent if m[0] == email][-1][2]
    code = re.search(r"\b(\d{8})\b", body).group(1)
    client.post(f"{_AUTH}/verify-email", json={"email": email, "code": code})
    token = client.post(f"{_AUTH}/login",
                        json={"username": username, "password": _PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _admin(client: TestClient) -> Dict[str, str]:
    token = client.post(f"{_AUTH}/login",
                        json={"username": "admin", "password": _ADMIN_PASS}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


_API = {"X-API-Key": _API_KEY}


def _save(client: TestClient, headers: Dict[str, str], fmt: str = "json") -> str:
    resp = client.post("/api/v1/enrich", headers=headers,
                       json={"ioc": _IOC, "save_report_format": fmt})
    assert resp.status_code == 200, resp.text
    report_id = resp.json()["report_id"]
    assert report_id
    return report_id


def _get(client: TestClient, headers: Dict[str, str], report_id: str) -> int:
    return client.get(f"/api/v1/reports/{report_id}", headers=headers).status_code


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_owner_reads_own_report_and_other_user_gets_404(client, fmt):
    ayse, mehmet = _user(client, "ayse"), _user(client, "mehmet")
    report_id = _save(client, ayse, fmt)
    assert _get(client, ayse, report_id) == 200
    assert _get(client, mehmet, report_id) == 404


def test_user_report_is_not_readable_with_an_api_key(client):
    report_id = _save(client, _user(client, "ayse"))
    assert _get(client, _API, report_id) == 404


def test_api_key_report_is_not_readable_by_a_user(client):
    report_id = _save(client, _API)
    assert _get(client, _API, report_id) == 200
    assert _get(client, _user(client, "ayse"), report_id) == 404


def test_admin_cannot_read_another_users_report(client):
    """Least privilege: being an administrator does not open others' reports."""
    report_id = _save(client, _user(client, "ayse"))
    assert _get(client, _admin(client), report_id) == 404


def test_batch_reports_belong_to_their_creator(client):
    ayse, mehmet = _user(client, "ayse"), _user(client, "mehmet")
    resp = client.post("/api/v1/enrich/batch", headers=ayse,
                       json={"iocs": [_IOC, "198.51.100.9"], "save_report_format": "json"})
    assert resp.status_code == 200, resp.text
    ids = [r["report_id"] for r in resp.json()["results"]]
    assert len(ids) == 2 and all(ids)
    for report_id in ids:
        assert _get(client, ayse, report_id) == 200
        assert _get(client, mehmet, report_id) == 404


def test_owner_is_never_part_of_the_served_report(client):
    ayse = _user(client, "ayse")
    report_id = _save(client, ayse)
    body = client.get(f"/api/v1/reports/{report_id}", headers=ayse).json()
    assert set(body["metadata"]) <= {"request_id", "ioc_type", "audience"}
    assert "user:" not in str(body)


# --- service level -------------------------------------------------------------------


def _service(tmp_path) -> EnrichmentService:
    return EnrichmentService(enricher=_Enricher(), report_store=ReportStore(base_dir=tmp_path))


def test_service_serves_a_report_only_to_its_owner(tmp_path):
    service = _service(tmp_path)
    report_id = service.enrich_single(
        EnrichRequest(ioc=_IOC, save_report_format="json"), owner="user:1"
    ).report_id
    assert service.get_report(report_id, owner="user:1") is not None
    assert service.get_report(report_id, owner="user:2") is None
    assert service.get_report(report_id) is None


def test_service_never_serves_an_unowned_report_to_a_principal(tmp_path):
    """Reports from before ownership (no owner) stay unreachable over HTTP."""
    service = _service(tmp_path)
    report_id = service.enrich_single(
        EnrichRequest(ioc=_IOC, save_report_format="json")
    ).report_id
    assert service.get_report(report_id, owner="api_key") is None
    assert service.get_report(report_id) is not None
