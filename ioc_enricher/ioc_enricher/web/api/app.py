"""
IOC Enricher web katmanı için FastAPI uygulama fabrikası.

Bu bir *kütüphane* modülüdür — modül seviye ``app = create_app()`` çağrısına
kadar import edilmesi güvenli ve yan etkisizdir. Özel bağımlılıklarla taze bir
app isteyen testler singleton'ı yeniden kullanmak yerine kendileri
``create_app()`` çağırmalıdır.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from ...utils.config import Config
from ...web.settings import WebSettings, load_settings
from .deps import get_settings
from .errors import install_exception_handlers
from .middleware import (
    BodySizeLimitMiddleware,
    RateLimitMiddleware,
    RequestIDMiddleware,
    RequestLoggingMiddleware,
    SecurityHeadersMiddleware,
    build_rate_limiter,
    install_uvicorn_access_scrubber,
)
from .routers import (
    accounts,
    admin_audit,
    admin_system,
    admin_users,
    ai_comments,
    announcement,
    auth,
    cache,
    enrich,
    health,
    me,
    mfa,
    provider_keys,
    provider_usage,
    providers,
    reports,
)
from .security.account_store import AccountStore
from .security.mailer import build_mailer
from .security.provider_key_check import check_provider_key
from .security.account_store import AccountStoreUnavailable
from .security.provider_key_vault import backfill_provider_key_fingerprints, build_vault
from .security.token_store import build_token_denylist
from .security.user_auth import (
    assert_dev_auth_bypass_allowed,
    log_auth_config_problems,
)

log = logging.getLogger(__name__)


def _docs_enabled(settings: WebSettings) -> bool:
    """
    Decide whether Swagger UI, ReDoc and the OpenAPI schema are served.

    ``enable_docs`` unset means "debug mode only", so a production-like
    deployment never publishes its API surface by default. Authenticated docs
    are not supported, so ``allow_docs_without_auth=False`` keeps them off.
    """
    enabled = settings.debug if settings.enable_docs is None else settings.enable_docs
    if enabled and not settings.allow_docs_without_auth:
        log.warning(
            "docs-disabled: IOC_WEB_ALLOW_DOCS_WITHOUT_AUTH=false and "
            "authenticated docs are not supported, so /docs, /redoc and "
            "/openapi.json are not served."
        )
        return False
    if enabled and not settings.debug:
        log.warning(
            "docs-exposed: /docs, /redoc and /openapi.json are public in a "
            "production-like deployment (IOC_WEB_ENABLE_DOCS=true)."
        )
    return enabled


#: How often never-verified accounts past their TTL are removed.
ACCOUNT_CLEANUP_INTERVAL_SECONDS = 3600.0


async def _account_cleanup_loop(store, *, interval_seconds: float) -> None:
    """Remove expired never-verified accounts on a schedule (they were only
    removed when someone else registered). Errors are logged, never fatal."""
    while True:
        try:
            removed = await asyncio.to_thread(store.purge_expired)
            if removed:
                log.info("account-cleanup: removed %d never-verified account(s)", removed)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("account-cleanup-failed error=%s", type(exc).__name__)
        await asyncio.sleep(interval_seconds)


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Runtime directories are created when the server starts, never on import.
    failed = Config.create_directories()
    if failed:
        log.warning(
            "startup: could not create runtime directories (%s); features "
            "that use them will fail until this is fixed.",
            ", ".join(failed),
        )
    store = getattr(app.state, "account_store", None)
    task = (
        asyncio.create_task(
            _account_cleanup_loop(store, interval_seconds=ACCOUNT_CLEANUP_INTERVAL_SECONDS)
        )
        if store is not None else None
    )
    try:
        yield
    finally:
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


def create_app(settings: WebSettings | None = None) -> FastAPI:
    """Build a configured :class:`FastAPI` instance."""
    settings = settings or load_settings()

    # Startup validation. The development-only auth bypass outside debug mode
    # is refused outright. Any other auth problem does not crash the process
    # (health stays reachable) but is logged loudly and fails closed per
    # request — see user_auth.resolve_jwt_config / require_api_key_or_user.
    assert_dev_auth_bypass_allowed(settings)
    log_auth_config_problems(settings)

    docs_enabled = _docs_enabled(settings)
    docs_url = "/docs" if docs_enabled else None
    redoc_url = "/redoc" if docs_enabled else None
    openapi_url = "/openapi.json" if docs_enabled else None

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=_lifespan,
        description=(
            "Threat-intel IOC enrichment API. Tüm istekler framework'ten bağımsız "
            "EnrichmentService üzerinden geçirilir — bkz `ioc_enricher.web.service`."
        ),
    )

    # ------------------------------------------------------------------
    # Middleware (registered in reverse execution order — the last one added
    # is the outermost on the inbound request).
    # ------------------------------------------------------------------

    app.add_middleware(GZipMiddleware, minimum_size=1024)

    # Rate limiting — only configured when enabled (so unit tests of the
    # business logic can run without tripping limits).
    if settings.rate_limit_enabled:
        # Redis-backed when IOC_WEB_REDIS_URL is set and importable; otherwise
        # a per-process in-memory limiter (see build_rate_limiter).
        limiter = build_rate_limiter(settings.redis_url)
        limiter.configure("enrich", settings.rate_limit_per_minute)
        limiter.configure("enrich_batch", settings.batch_rate_limit_per_minute)
        # Provider quotas: every unique IOC costs one unit, per client per
        # minute and per principal per day (charged by the enrich router).
        from .middleware.rate_limit import (
            AI_COMMENT_ACCOUNT_ROUTE_KEY,
            AI_COMMENT_ROUTE_KEY,
            AI_COMMENTS_PER_MINUTE,
            DAILY_WINDOW_SECONDS,
            IOC_DAILY_ROUTE_KEY,
            IOC_UNITS_ROUTE_KEY,
        )
        from ..schemas import _MAX_BATCH_SIZE

        limiter.configure(IOC_UNITS_ROUTE_KEY, settings.ioc_rate_limit_per_minute)
        limiter.configure(
            IOC_DAILY_ROUTE_KEY, settings.daily_ioc_quota,
            window_seconds=DAILY_WINDOW_SECONDS,
        )
        if 0 < settings.ioc_rate_limit_per_minute < _MAX_BATCH_SIZE:
            log.warning(
                "config: IOC_WEB_IOC_RATE_LIMIT_PER_MIN=%d is below the batch "
                "size limit (%d); larger batches will always be rejected.",
                settings.ioc_rate_limit_per_minute, _MAX_BATCH_SIZE,
            )
        limiter.configure(AI_COMMENT_ROUTE_KEY, AI_COMMENTS_PER_MINUTE)
        limiter.configure(AI_COMMENT_ACCOUNT_ROUTE_KEY, AI_COMMENTS_PER_MINUTE)
        limiter.configure("clear_cache", settings.clear_cache_per_minute)
        # Administrator actions on an account (mail, sessions) and the audit
        # export: rare by nature, so the account-flow limit fits.
        limiter.configure("admin_action", settings.account_rate_limit_per_minute)
        limiter.configure("admin_export", settings.account_rate_limit_per_minute)
        # Auth endpoints: throttle password guessing (and the Argon2 CPU it
        # costs) and refresh-token hammering, per client identity.
        limiter.configure("auth_login", settings.login_rate_limit_per_minute)
        from .middleware.rate_limit import (
            LOGIN_ACCOUNT_ROUTE_KEY,
            LOGIN_ACCOUNT_WINDOW_SECONDS,
        )

        limiter.configure(
            LOGIN_ACCOUNT_ROUTE_KEY, settings.login_account_rate_limit,
            window_seconds=LOGIN_ACCOUNT_WINDOW_SECONDS,
        )
        limiter.configure("auth_refresh", settings.refresh_rate_limit_per_minute)
        # Account flows: e-mail sending (register / resend / forgot) and code
        # guessing (verify / reset).
        limiter.configure("auth_account", settings.account_rate_limit_per_minute)
        limiter.configure("auth_code", settings.code_rate_limit_per_minute)
        # Own provider keys: each check is a live call to the provider.
        limiter.configure("provider_keys", settings.provider_key_rate_limit_per_minute)
        from .middleware.rate_limit import PROVIDER_KEY_ACCOUNT_ROUTE_KEY

        limiter.configure(
            PROVIDER_KEY_ACCOUNT_ROUTE_KEY, settings.provider_key_rate_limit_per_minute
        )
        app.state.rate_limiter = limiter  # exposed for tests
        app.add_middleware(
            RateLimitMiddleware,
            limiter=limiter,
            api_prefix=settings.api_prefix,
            trust_proxy=settings.trust_proxy_headers,
            trusted_proxies=settings.trusted_proxies,
        )

    # One client-IP key for the app's access log and uvicorn's: configured,
    # or random for this app instance (see middleware/logging.py).
    ip_hash_key = settings.access_log_ip_key or secrets.token_hex(32)
    # Same pseudonym in the auth audit lines (security.user_auth._log_invalid).
    app.state.ip_hash_key = ip_hash_key
    app.add_middleware(RequestLoggingMiddleware, ip_hash_key=ip_hash_key)
    install_uvicorn_access_scrubber(ip_hash_key)
    app.add_middleware(
        SecurityHeadersMiddleware,
        hsts_enabled=settings.hsts_enabled,
        hsts_max_age=settings.hsts_max_age,
    )
    app.add_middleware(RequestIDMiddleware)
    app.add_middleware(
        BodySizeLimitMiddleware, max_body_bytes=settings.max_request_body_bytes
    )

    # CORS is registered last so it is the OUTERMOST middleware: the 413 of
    # the body-size limit and the 429 of the rate limiter must carry the CORS
    # headers too, otherwise the browser hides them as network errors.
    #
    # Tarayıcı kullanıcı-auth'u aktifse, frontend httpOnly refresh cookie'yi
    # `credentials: "include"` ile gönderir; bu da `allow_credentials=True`
    # ve açık (wildcard olmayan) bir origin listesi gerektirir — ikincisi
    # settings._env_list tarafından zaten garanti edilir. Sadece API-key auth
    # kullanılıyorsa credentials kapalı kalır, böylece yanlışlıkla bir cookie
    # isteği yetkilendiremez.
    cors_allow_credentials = settings.user_auth_enabled
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_allowed_origins),
        allow_credentials=cors_allow_credentials,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "X-Request-ID",
            "Authorization",
            "X-CSRF-Token",
        ],
        expose_headers=[
            "X-Request-ID",
            admin_audit.EXPORT_TRUNCATED_HEADER,
            admin_audit.EXPORT_TOTAL_HEADER,
        ],
        max_age=600,
    )

    # ------------------------------------------------------------------
    # Routers
    # ------------------------------------------------------------------
    app.include_router(health.router, prefix=settings.api_prefix)
    app.include_router(auth.router, prefix=settings.api_prefix)
    app.include_router(accounts.router, prefix=settings.api_prefix)
    app.include_router(admin_users.router, prefix=settings.api_prefix)
    app.include_router(admin_audit.router, prefix=settings.api_prefix)
    app.include_router(admin_system.router, prefix=settings.api_prefix)
    app.include_router(announcement.router, prefix=settings.api_prefix)
    app.include_router(provider_keys.router, prefix=settings.api_prefix)
    app.include_router(me.router, prefix=settings.api_prefix)
    app.include_router(mfa.router, prefix=settings.api_prefix)
    app.include_router(enrich.router, prefix=settings.api_prefix)
    app.include_router(providers.router, prefix=settings.api_prefix)
    app.include_router(cache.router, prefix=settings.api_prefix)
    app.include_router(reports.router, prefix=settings.api_prefix)
    app.include_router(ai_comments.router, prefix=settings.api_prefix)
    app.include_router(provider_usage.router, prefix=settings.api_prefix)

    # ------------------------------------------------------------------
    # Exception handlers (after routers — handlers are registered globally
    # but FastAPI requires the app instance regardless).
    # ------------------------------------------------------------------
    install_exception_handlers(app)

    # Stash settings so test code can introspect.
    app.state.settings = settings
    app.state.started_at = time.monotonic()  # GET /admin/system: uptime

    # Token revocation store. Redis-backed when IOC_WEB_REDIS_URL is set and
    # the redis package is importable; otherwise a SQLite file next to the
    # account database (survives restarts, shared by local workers); with no
    # account database, process-local memory (see build_token_denylist).
    denylist_path = (
        Path(settings.accounts_db_path).with_name("token_denylist.db")
        if settings.accounts_db_path else None
    )
    app.state.token_denylist = build_token_denylist(
        settings.redis_url, sqlite_path=denylist_path
    )

    # Registered accounts (SQLite; created on the first registration, schema
    # migrated on open — see account_store). None: bootstrap admin only.
    app.state.account_store = (
        AccountStore(settings.accounts_db_path) if settings.accounts_db_path else None
    )
    # Outbound mail for account codes; a disabled mailer is reported to
    # clients as "not_configured", never as sent.
    app.state.mailer = build_mailer(settings)
    # Users' own provider API keys: encrypted with this vault; None = feature
    # off (keys cannot be stored, enrichment uses the server keys).
    app.state.provider_key_vault = build_vault(settings)
    # Keys stored before the one-account-per-key rule get their fingerprint.
    if app.state.provider_key_vault is not None and app.state.account_store is not None:
        try:
            backfill_provider_key_fingerprints(app.state.account_store, app.state.provider_key_vault)
        except AccountStoreUnavailable:
            log.warning("provider-key-fingerprint-backfill-skipped: account store unavailable")
    app.state.provider_key_checker = check_provider_key
    # AI comments being written right now, by report id.
    app.state.ai_comment_flights = ai_comments.CommentFlights()
    if settings.user_auth_enabled and settings.registration_enabled:
        if not app.state.mailer.configured:
            log.warning(
                "email-not-configured: registration is enabled but SMTP is not "
                "configured; new accounts cannot be verified until "
                "IOC_WEB_SMTP_HOST and IOC_WEB_SMTP_FROM are set."
            )

    # Bind this concrete settings instance to ``get_settings`` so every
    # dependency (auth policies, etc.) sees the same WebSettings the app was
    # built with — even when the global ``_default_settings`` lru_cache holds
    # a different instance.
    app.dependency_overrides[get_settings] = lambda: settings

    return app


# Module-level instance for ``uvicorn ioc_enricher.web.api.app:app``.
app = create_app()
