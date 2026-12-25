"""``GET /api/v1/reports/{report_id}``."""
from __future__ import annotations

from fastapi.testclient import TestClient

from .conftest import FakeService  # type: ignore


_UUID = "11111111-1111-4111-8111-111111111111"


class TestReports:
    def test_found(self, client: TestClient, fake_service: FakeService) -> None:
        fake_service.add_report(
            _UUID,
            {
                "report_id": _UUID,
                "format": "json",
                "content": {"ioc": "8.8.8.8", "ioc_type": "ipv4",
                            "risk": {"score": 0, "level": "LOW"}},
                "metadata": {},
                "created_at": None,
            },
        )
        r = client.get(f"/api/v1/reports/{_UUID}")
        assert r.status_code == 200
        body = r.json()
        assert body["report_id"] == _UUID
        assert body["format"] == "json"

    def test_json_report_that_is_not_a_report_is_not_served(
        self, client: TestClient, fake_service: FakeService
    ) -> None:
        # The reader's view cannot be applied to content that is not a
        # report, so it is never served as-is (fail closed).
        fake_service.add_report(
            _UUID,
            {"report_id": _UUID, "format": "json", "content": {"hello": "world"},
             "metadata": {}, "created_at": None},
        )
        assert client.get(f"/api/v1/reports/{_UUID}").status_code == 404

    def test_missing_returns_404(self, client: TestClient) -> None:
        r = client.get(f"/api/v1/reports/{_UUID}")
        assert r.status_code == 404

    def test_traversal_rejected(self, client: TestClient) -> None:
        # Path regex on the route means traversal attempts never reach the
        # handler — they 404 because no route matches.
        r = client.get("/api/v1/reports/..%2F..%2Fetc%2Fpasswd")
        assert r.status_code in (404, 422)

    def test_non_uuid_rejected(self, client: TestClient) -> None:
        r = client.get("/api/v1/reports/not-a-uuid")
        # FastAPI returns 422 when a path-pattern constraint fails.
        assert r.status_code == 422

    def test_report_of_another_principal_is_404(
        self, client: TestClient, fake_service: FakeService
    ) -> None:
        fake_service.add_report(
            _UUID,
            {"report_id": _UUID, "format": "json", "content": {}, "metadata": {},
             "created_at": None},
            owner="user:7",
        )
        r = client.get(f"/api/v1/reports/{_UUID}")
        assert r.status_code == 404
        assert fake_service.report_owners[-1] == "api_key"

    def test_enrich_saves_reports_for_the_caller(
        self, client: TestClient, fake_service: FakeService
    ) -> None:
        r = client.post("/api/v1/enrich", json={"ioc": "8.8.8.8"})
        assert r.status_code == 200
        assert fake_service.report_owners[-1] == "api_key"
        r = client.post("/api/v1/enrich/batch", json={"iocs": ["8.8.8.8"]})
        assert r.status_code == 200
        assert "api_key" in fake_service.report_owners
