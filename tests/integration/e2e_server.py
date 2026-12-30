"""
Browser-integration test server: the REAL FastAPI app with a FAKE enricher.

Used by ``frontend/playwright.integration.config.ts``. Everything security
relevant is real — JWT login, httpOnly refresh cookie, CSRF double-submit,
single-use refresh rotation, logout revocation, rate limiting, report store —
while enrichment is served by an in-process fake so no provider or AI API is
ever contacted (no network, no paid calls, no API keys).

Run:  python tests/integration/e2e_server.py  [--port 8765]
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import os
import secrets
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

# Configuration comes only from this file — never from a developer's .env.
os.environ["IOC_ENRICHER_DOTENV"] = "0"
# Console log only: the default LOG_FILE (logs/ioc_enricher.log under the
# working directory) would put a runtime log into frontend/.
os.environ["LOG_FILE"] = ""

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "ioc_enricher"))

import uvicorn  # noqa: E402

from ioc_enricher.core.analyzer import AIAnalyzer  # noqa: E402
from ioc_enricher.core.scoring import RiskScorer  # noqa: E402
from ioc_enricher.core.validator import IOCValidator  # noqa: E402
from ioc_enricher.mitre.mapper import MITREMapper  # noqa: E402
from ioc_enricher.models.result import (  # noqa: E402
    EnrichmentResult,
    MITREEntry,
    ProviderResult,
    ProviderStatus,
    RiskLevel,
    RiskScore,
    ScoreBreakdown,
)
from ioc_enricher.web.api.app import create_app  # noqa: E402
from ioc_enricher.web.api.deps import get_enrichment_service  # noqa: E402
from ioc_enricher.web.api.security.account_store import (  # noqa: E402
    PURPOSE_EMAIL_VERIFICATION,
    AuditEntry,
)
from ioc_enricher.web.api.security.password import hash_password  # noqa: E402
from ioc_enricher.web.api.security.provider_key_vault import generate_key  # noqa: E402
from ioc_enricher.web.report_store import ReportStore  # noqa: E402
from ioc_enricher.web.service import EnrichmentService  # noqa: E402
from ioc_enricher.web.settings import WebSettings  # noqa: E402

# Fixed, test-only credentials (shared with the Playwright spec).
E2E_USERNAME = "e2e-admin"
E2E_PASSWORD = "E2E-Integration-Pass-1!"
# A registered, verified SOC analyst: the technical report (score breakdown,
# raw report) is shown to this role only. Same password as the admin.
E2E_ANALYST_USERNAME = "e2e-analyst"
E2E_ANALYST_EMAIL = "e2e-analyst@example.test"
# Strict own-key mode: only an account with a verified provider key can
# analyse. These placeholders are never sent anywhere (the enricher is fake).
E2E_ANALYST_PROVIDERS = ("virustotal", "abuseipdb", "otx", "crowdsec", "shodan")
# A stored administrator with MFA enabled (the admin panel requires it). The
# TOTP key is the password's bytes, so the spec can compute codes.
E2E_PANEL_ADMIN = "e2e-panel-admin"


class _FakeCache:
    def stats(self):
        return {"entry_count": 0, "total_size_kb": 0.0, "ttl_hours": 24.0, "enabled": True}

    def clear(self) -> int:
        return 0


class _FakeAI:
    enabled = False


class FakeEnricher:
    """Deterministic, offline stand-in for IOCEnricher."""

    def __init__(self) -> None:
        self._cache = _FakeCache()
        self._ai = _FakeAI()

    def provider_status(self):
        return {"VirusTotal": True}

    def enrich(
        self, raw_ioc: str, save_report=None, use_cache: bool = True,
        credentials=None, cache_namespace=None, refresh: bool = False,
        allow_lookup=None, usage=None,
    ):
        ioc, error = IOCValidator.validate(raw_ioc.strip())
        if error or ioc is None:
            raise ValueError(error or "Invalid IOC.")
        if ioc.value in _SCORED_FIXTURES:
            return self._scored(ioc, save_report)
        bad = ioc.value.startswith("evil")
        return EnrichmentResult(
            ioc=ioc.value,
            ioc_type=ioc.ioc_type,
            provider_results={
                "VirusTotal": ProviderResult(
                    "VirusTotal",
                    ProviderStatus.SUCCESS,
                    {"malicious": 40 if bad else 0, "harmless": 30},
                    response_time=0.05,
                )
            },
            risk_score=RiskScore(
                score=85 if bad else 10,
                level=RiskLevel.CRITICAL if bad else RiskLevel.LOW,
                breakdown=ScoreBreakdown(virustotal=85 if bad else 10),
                reasons=["40 engines flag it"] if bad else ["No malicious detections"],
                detection_confidence=0.9,
            ),
            mitre_mappings=[
                MITREEntry("Command and Control", "T1071", "Application Layer Protocol", "C2")
            ] if bad else [],
            ai_analysis=None,
            execution_time=0.1,
            timestamp=datetime.now(timezone.utc),
        )

    def _scored(self, ioc, save_report=None):
        """Fixture provider data → REAL scorer, MITRE mapper and offline AI
        fallback (no network). Exercises the scoring/DTO path end to end."""
        provider_results = _SCORED_FIXTURES[ioc.value]()
        risk = RiskScorer().score(
            provider_results, ioc_value=ioc.value, ioc_type=ioc.ioc_type
        )
        return EnrichmentResult(
            ioc=ioc.value,
            ioc_type=ioc.ioc_type,
            provider_results=provider_results,
            risk_score=risk,
            mitre_mappings=MITREMapper().map(ioc.ioc_type, provider_results),
            ai_analysis=AIAnalyzer(enabled=False).offline_analysis(
                risk, ioc_type=ioc.ioc_type
            ),
            execution_time=0.1,
            timestamp=datetime.now(timezone.utc),
        )


def _ok(name: str, data: dict) -> ProviderResult:
    return ProviderResult(name, ProviderStatus.SUCCESS, data, response_time=0.05)


# Deterministic provider payloads mirroring live observations (scoring audit).
_SCORED_FIXTURES = {
    # Tor exit node: AbuseIPDB 100% / Tor, VT 13/92, OTX 50, Shodan HTTP 403.
    "185.220.101.1": lambda: {
        "AbuseIPDB": _ok("AbuseIPDB", {
            "abuse_confidence_score": 100, "total_reports": 409, "is_tor": True,
        }),
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 13, "suspicious_count": 4, "total_engines": 92,
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 50}),
        "CrowdSec": _ok("CrowdSec", {"reputation": "unknown"}),
        "Shodan": ProviderResult(
            "Shodan", ProviderStatus.ERROR, error="HTTP 403", response_time=0.05
        ),
    },
    # Generic URL: VT 0/93 (63 harmless), 17 OTX pulses — previously 35 MEDIUM.
    "https://example.com/": lambda: {
        "VirusTotal": _ok("VirusTotal", {
            "malicious_count": 0, "suspicious_count": 0, "harmless_count": 63,
            "total_engines": 93, "reputation": -346,
        }),
        "AlienVault OTX": _ok("AlienVault OTX", {"pulse_count": 17}),
    },
    # Email with no provider answer at all.
    "security@example.com": lambda: {},
}


def _add_refresh_response_delay(app, delay_ms: int) -> None:
    """
    TEST-ONLY: hold POST /auth/refresh responses for *delay_ms* AFTER the
    handler has run (token already consumed + successor minted). This opens a
    deterministic window in which a page reload / second tab races an
    in-flight refresh — the condition behind the rapid-reload logout bug.
    """
    if delay_ms <= 0:
        return

    @app.middleware("http")
    async def _delay(request, call_next):
        response = await call_next(request)
        if request.method == "POST" and request.url.path.endswith("/auth/refresh"):
            await asyncio.sleep(delay_ms / 1000)
        return response


def _seed_account(store, username: str, email: str, **fields):
    """Create a verified account through the store's public API."""
    record = store.create_user(
        username=username, email=email, password_hash=hash_password(E2E_PASSWORD), **fields
    )
    seed = secrets.token_hex(16)
    store.issue_code(record.id, PURPOSE_EMAIL_VERIFICATION, seed, ttl_seconds=60)
    if not store.verify_email(record.id, seed, max_attempts=1):
        raise RuntimeError(f"could not verify the E2E account {username}")
    return record


def _seed_analyst(store, vault) -> None:
    """Create the verified analyst account, with verified provider keys."""
    record = _seed_account(store, E2E_ANALYST_USERNAME, E2E_ANALYST_EMAIL, role="analyst")
    for provider in E2E_ANALYST_PROVIDERS:
        nonce, ciphertext = vault.encrypt(record.id, provider, f"e2e-placeholder-{provider}")
        store.save_provider_key(record.id, provider, nonce, ciphertext, last4=None)
        if not store.set_provider_key_status(record.id, provider, "verified"):
            raise RuntimeError(f"could not seed the E2E {provider} key")


def _seed_admin_panel(store, vault) -> None:
    """The panel's administrator, an account with an open SOC request, a
    deleted account, and audit records at fixed times (admin-panel.spec.ts)."""
    admin = _seed_account(store, E2E_PANEL_ADMIN, "e2e-panel-admin@example.test", role="admin")
    totp_secret = base64.b32encode(E2E_PASSWORD.encode()).decode().rstrip("=")
    store.mfa_begin(admin.id, *vault.encrypt_mfa_secret(admin.id, totp_secret))
    if not store.mfa_activate(admin.id, 0, []):
        raise RuntimeError("could not enable MFA for the E2E panel administrator")
    pending = _seed_account(
        store, "e2e-pending", "e2e-pending@example.test", requested_role="analyst"
    )
    deleted = _seed_account(store, "e2e-deleted", "e2e-deleted@example.test")

    def record(at: str, action: str, target_id: int, actor_id=admin.id, detail=None) -> None:
        moment = int(datetime.fromisoformat(at).timestamp())
        store._clock = lambda: moment
        store.record_audit(AuditEntry("e2e-seed", actor_id, action, detail), target_id)

    # An account deleted before names were recorded: only its number is left.
    record("2026-12-20T09:00:00Z", "status", 999, detail="active->inactive")
    for second in range(25):
        record(f"2026-12-10T10:00:{second:02d}Z", "role", pending.id, detail="analyst->user")
    record("2026-12-22T12:00:00Z", "mfa-disable", pending.id, actor_id=pending.id)
    # 24 December 00:30, and 25 December 00:00, in Europe/Istanbul.
    record("2026-12-23T21:30:00Z", "mfa-throttled", pending.id, actor_id=pending.id)
    record("2026-12-24T21:00:00Z", "role", deleted.id, detail="user->analyst")
    store._clock = time.time
    store.delete_user(deleted.id, audit=AuditEntry(E2E_PANEL_ADMIN, admin.id, "delete"))


def build_app(frontend_origin: str, refresh_delay_ms: int = 0):
    settings = WebSettings(
        debug=False,
        enable_docs=False,
        user_auth_enabled=True,
        jwt_secret_key=secrets.token_urlsafe(48),
        bootstrap_admin_username=E2E_USERNAME,
        bootstrap_admin_password_hash=hash_password(E2E_PASSWORD),
        cors_allowed_origins=[frontend_origin],
        rate_limit_enabled=True,
        login_rate_limit_per_minute=60,
        refresh_rate_limit_per_minute=120,
        provider_key_encryption_key=generate_key(),
        accounts_db_path=str(Path(tempfile.mkdtemp(prefix="ioc-e2e-accounts-")) / "accounts.db"),
    )
    app = create_app(settings)
    # Saving a provider key tries it live; here nothing leaves the machine.
    app.state.provider_key_checker = lambda provider, api_key: "verified"
    _seed_analyst(app.state.account_store, app.state.provider_key_vault)
    _seed_admin_panel(app.state.account_store, app.state.provider_key_vault)
    service = EnrichmentService(
        enricher=FakeEnricher(),
        report_store=ReportStore(base_dir=tempfile.mkdtemp(prefix="ioc-e2e-reports-")),
        batch_deadline_seconds=25,
    )
    app.dependency_overrides[get_enrichment_service] = lambda: service
    _add_refresh_response_delay(app, refresh_delay_ms)
    return app


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--frontend-origin", default="http://127.0.0.1:4175")
    parser.add_argument("--refresh-delay-ms", type=int, default=0)
    args = parser.parse_args()
    uvicorn.run(
        build_app(args.frontend_origin, args.refresh_delay_ms),
        host="127.0.0.1",
        port=args.port,
        log_level="warning",
    )


if __name__ == "__main__":
    main()
