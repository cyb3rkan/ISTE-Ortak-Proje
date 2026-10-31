"""
Regression tests: Swagger UI, ReDoc and the OpenAPI schema are not served by
a production-like deployment unless explicitly enabled.

Before the fix ``IOC_WEB_ENABLE_DOCS`` defaulted to true, so every deployment
that did not override it published its full API surface at ``/docs``,
``/redoc`` and ``/openapi.json``, and ``IOC_WEB_ALLOW_DOCS_WITHOUT_AUTH=false``
had no effect at all.

``IOC_WEB_ENABLE_DOCS`` unset means "follow the environment": on in debug
mode, off otherwise. An explicit true/false always wins.
"""
from __future__ import annotations

import secrets

import logging

import pytest
from fastapi.testclient import TestClient

from ioc_enricher.web.api.app import create_app
from ioc_enricher.web.settings import WebSettings, load_settings

_DOCS_PATHS = ["/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"]
_API_KEY = "test-api-key-" + secrets.token_urlsafe(24)


def _client(**overrides) -> TestClient:
    # An auth mode is configured, as in any real deployment.
    base = dict(auth_enabled=True, api_keys=[_API_KEY], rate_limit_enabled=False)
    base.update(overrides)
    return TestClient(create_app(WebSettings(**base)), raise_server_exceptions=False)


class TestProductionDefault:
    @pytest.mark.parametrize("path", _DOCS_PATHS)
    def test_docs_not_served(self, path: str) -> None:
        assert _client().get(path).status_code == 404

    def test_schema_not_served_even_with_a_valid_key(self) -> None:
        r = _client().get("/openapi.json", headers={"X-API-Key": _API_KEY})
        assert r.status_code == 404

    def test_env_leaves_docs_unset(self, monkeypatch) -> None:
        monkeypatch.delenv("IOC_WEB_ENABLE_DOCS", raising=False)
        monkeypatch.delenv("IOC_WEB_DEBUG", raising=False)
        settings = load_settings()
        assert settings.enable_docs is None
        assert settings.debug is False


class TestDevelopment:
    @pytest.mark.parametrize("path", _DOCS_PATHS)
    def test_debug_serves_docs(self, path: str) -> None:
        assert _client(debug=True).get(path).status_code == 200

    def test_debug_schema_lists_the_api(self) -> None:
        schema = _client(debug=True).get("/openapi.json").json()
        assert "/api/v1/enrich" in schema["paths"]

    @pytest.mark.parametrize("path", _DOCS_PATHS)
    def test_debug_can_turn_docs_off(self, path: str) -> None:
        assert _client(debug=True, enable_docs=False).get(path).status_code == 404


class TestExplicitConfiguration:
    @pytest.mark.parametrize("path", _DOCS_PATHS)
    def test_production_serves_docs_when_enabled(self, path: str) -> None:
        assert _client(enable_docs=True).get(path).status_code == 200

    def test_production_opt_in_is_logged(self, caplog) -> None:
        with caplog.at_level(logging.WARNING, logger="ioc_enricher"):
            _client(enable_docs=True)
        assert "docs-exposed" in caplog.text

    def test_debug_docs_are_not_flagged(self, caplog) -> None:
        with caplog.at_level(logging.WARNING, logger="ioc_enricher"):
            _client(debug=True)
        assert "docs-exposed" not in caplog.text

    @pytest.mark.parametrize(
        "overrides",
        [
            pytest.param({"enable_docs": True}, id="production-opt-in"),
            pytest.param({"debug": True}, id="debug"),
        ],
    )
    @pytest.mark.parametrize("path", _DOCS_PATHS)
    def test_docs_without_auth_disallowed_keeps_them_off(
        self, overrides: dict, path: str
    ) -> None:
        client = _client(allow_docs_without_auth=False, **overrides)
        assert client.get(path).status_code == 404

    def test_docs_without_auth_disallowed_is_logged(self, caplog) -> None:
        with caplog.at_level(logging.WARNING, logger="ioc_enricher"):
            _client(enable_docs=True, allow_docs_without_auth=False)
        assert "docs-disabled" in caplog.text

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("true", True),
            ("1", True),
            ("false", False),
            ("off", False),
            ("", None),
            ("  ", None),
        ],
    )
    def test_env_values(self, monkeypatch, raw: str, expected) -> None:
        monkeypatch.setenv("IOC_WEB_ENABLE_DOCS", raw)
        assert load_settings().enable_docs is expected
