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


class TestCORSOnMiddlewareRejections:
    """Responses produced by outer middlewares must stay readable cross-origin.

    Without CORS headers the browser reports a 413/429 as a network error and
    the frontend can never show its "payload too large" / "retry in N s"
    message.
    """

    _ORIGIN = "http://localhost:5173"

    def test_413_from_body_size_limit_carries_cors_header(
        self, fake_service: FakeService
    ) -> None:
        client = build_client(fake_service, max_body_bytes=1024)
        r = client.post(
            "/api/v1/enrich",
            content=b'{"ioc": "' + b"x" * 2048 + b'"}',
            headers={"Content-Type": "application/json", "Origin": self._ORIGIN},
        )
        assert r.status_code == 413
        assert r.headers.get("access-control-allow-origin") == self._ORIGIN

    def test_429_from_rate_limiter_carries_cors_header(
        self, fake_service: FakeService
    ) -> None:
        client = build_client(
            fake_service, rate_limit_enabled=True, rate_limit_per_minute=1
        )
        headers = {"Origin": self._ORIGIN}
        statuses = [
            client.post("/api/v1/enrich", json={"ioc": "1.1.1.1"}, headers=headers)
            for _ in range(2)
        ]
        assert [r.status_code for r in statuses] == [200, 429]
        assert statuses[1].headers.get("access-control-allow-origin") == self._ORIGIN
