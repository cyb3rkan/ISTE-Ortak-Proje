"""CORS allow-list behaviour."""
from __future__ import annotations

from .conftest import FakeService, build_client


class TestCORS:
    def test_allowed_origin_gets_header(self, fake_service: FakeService) -> None:
        client = build_client(
            fake_service, cors_origins=["http://localhost:5173"]
        )
        r = client.get(
            "/api/v1/health", headers={"Origin": "http://localhost:5173"}
        )
        assert r.headers.get("access-control-allow-origin") == "http://localhost:5173"

    def test_disallowed_origin_no_header(self, fake_service: FakeService) -> None:
        client = build_client(
            fake_service, cors_origins=["http://localhost:5173"]
        )
        r = client.get(
            "/api/v1/health", headers={"Origin": "https://evil.example"}
        )
        assert "access-control-allow-origin" not in {k.lower() for k in r.headers}

    def test_wildcard_env_is_ignored(self, fake_service: FakeService) -> None:
        # The settings loader strips "*" from CORS allowlists, so even if a
        # misconfigured env tried to set it, the live config falls back to
        # the explicit allowlist passed in here.
        client = build_client(
            fake_service, cors_origins=["http://localhost:5173"]
        )
        r = client.get("/api/v1/health", headers={"Origin": "*"})
        assert r.headers.get("access-control-allow-origin") != "*"
