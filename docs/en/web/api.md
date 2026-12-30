# Web API

Every path below is relative to `/api/v1`. Setup steps: [README](../../../README.en.md).

## Web adapter (framework-free service layer)

The framework-free **service layer** lives under `ioc_enricher/ioc_enricher/web/`.
It exposes the enrichment engine through a Python service object with web-safe
Pydantic DTOs, sanitised provider summaries and UUID-based report storage:

```python
from ioc_enricher.web.service import EnrichmentService
from ioc_enricher.web.schemas import EnrichRequest

dto = EnrichmentService().enrich_single(EnrichRequest(ioc="203.0.113.7"))
```

This service has **no FastAPI / auth / database** dependency of its own; it is
deliberately reusable from the CLI, a background worker, or the FastAPI app.

## FastAPI backend

The HTTP layer sits at `ioc_enricher/ioc_enricher/web/api/` and is exposed as a
ready-to-run ASGI app. It supports two independent auth modes — server-to-
server **API keys** and browser **user JWT auth** (see [Authentication](authentication.md)) — and an optional Redis backend for rate limiting and token
revocation.

```bash
# Run the API locally without credentials (single worker; development only —
# debug mode plus the explicit bypass, see authentication.md):
IOC_WEB_DEBUG=true IOC_WEB_DEV_ALLOW_UNAUTHENTICATED=true uvicorn ioc_enricher.web.api.app:app --reload

# Health check:
curl http://127.0.0.1:8000/api/v1/health

# Single IOC enrichment (Windows cmd line continuation "^"):
curl -X POST http://127.0.0.1:8000/api/v1/enrich ^
     -H "Content-Type: application/json" ^
     -d "{\"ioc\":\"203.0.113.7\",\"ioc_type\":\"ipv4\"}"

# Batch enrichment (max 50 IOCs):
curl -X POST http://127.0.0.1:8000/api/v1/enrich/batch ^
     -H "Content-Type: application/json" ^
     -d "{\"iocs\":[\"203.0.113.7\",\"malicious.example.com\"]}"
```

OpenAPI docs (`/docs`, `/redoc`, `/openapi.json`) are served at
`http://127.0.0.1:8000/docs` in debug mode. A production-like deployment
(`IOC_WEB_DEBUG=false`) does not serve them unless `IOC_WEB_ENABLE_DOCS=true`
(logged as `docs-exposed` at startup).

**Endpoints (all under `/api/v1`)**:

| Method | Path                           | Notes                                        |
|--------|--------------------------------|----------------------------------------------|
| GET    | `/health`                      | Liveness; no secrets in the response.        |
| POST   | `/enrich`                      | Single IOC enrichment.                       |
| POST   | `/enrich/batch`                | Up to 50 IOCs; partial failures supported.   |
| GET    | `/providers`                   | Provider status without API keys.            |
| GET    | `/cache`                       | Cache stats (counts only, no IOC values).    |
| DELETE | `/cache?confirm=true`          | Clear cache. Admin API key, or the System Administrator (env bootstrap admin) when signed in; other admin accounts get 403. |
| GET    | `/reports/{report_id}`         | UUID-keyed report retrieval.                 |
| POST/GET | `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/me` | Browser user auth — see [Authentication](authentication.md#browser-user-authentication-jwt). |

**Security defaults**:

- With no auth mode configured the API fails closed: protected endpoints
  answer 503 and `DELETE /cache` 403; `/health` stays public.
- All API keys stay in the backend env; nothing secret is ever returned.
- CORS allow-list defaults to local dev origins; `*` is rejected.
- Hardening headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy`, `Content-Security-Policy`) are set on every response.
- `X-Request-ID` is generated per request and surfaced in every error payload
  (RFC 7807-style problem JSON).
- Per-IP rate limit on `/enrich` (30/min), `/enrich/batch` (5/min),
  `DELETE /cache` (1/min), `/auth/login` (10/min) and `/auth/refresh`
  (30/min). IPv6 clients are counted per /64 network, so rotating addresses
  inside one prefix does not reset a limit. `/auth/login` is also limited per
  account, from any client: `IOC_WEB_LOGIN_ACCOUNT_RATE_LIMIT` (20) attempts
  per 15 minutes (0 = off). A browser that signed in to the account before has
  its own budget, so strangers cannot lock the owner out of it. In-memory by default (expired windows are swept);
  **Redis-backed when `IOC_WEB_REDIS_URL` is set** — required for correct
  limiting across multiple workers.
- IOC units protect provider quotas: `/enrich` costs 1, `/enrich/batch` 1 per
  unique IOC — at most `IOC_WEB_IOC_RATE_LIMIT_PER_MIN` (60) per client per
  minute and `IOC_WEB_DAILY_IOC_QUOTA` (500) per principal per day. A batch
  that does not fit is refused whole with 429 before any provider call;
  items it skips at its deadline are refunded to the minute and day they were
  charged in, never to a later one. IOCs in the caller's own cache cost nothing.
- Enrichment results are cached per principal, never shared between users,
  so a cache hit cannot reveal that someone else looked an IOC up.
- Report detail follows the account role and is applied by the API itself
  (`/enrich`, `/enrich/batch`, `/reports/{id}`): `user` accounts receive the
  plain report (technical fields are not sent), `analyst` (SOC) accounts and
  API-key integrations the full technical report. `admin` accounts cannot
  analyse; reports they saved before becoming an administrator are served as the
  technical report plus an operations block (`meta.admin`: timings, provider
  outcomes, cache state, which providers ran on the account's own keys — never
  key material). `meta.audience` names the view. A markdown report saved for
  a more detailed view is not served to a plainer reader.
- Structured JSON access logging — never logs request bodies, credential or
  cookie headers, API keys, tokens, or raw client IPs. The client IP is
  logged as a keyed HMAC pseudonym: with `IOC_WEB_ACCESS_LOG_IP_KEY` set it
  is stable across restarts and workers, otherwise the key is random per
  process (correlation within one process only). Pseudonymous, not
  anonymous: whoever holds the key can test candidate addresses. uvicorn's
  own access line is rewritten the same way (client pseudonym, report ids
  cut to 8 hex digits, secret-shaped query values masked), and `urllib3` /
  `requests` records — a retry warning names the provider request path,
  i.e. the IOC and Shodan's `key=` — get the application masking with
  request paths replaced by `/<redacted>`.
- Request bodies are capped at 256 KiB (`IOC_WEB_MAX_BODY_BYTES`).
- A batch stops starting new IOCs after `IOC_WEB_BATCH_DEADLINE_SECONDS`
  (default 120); the rest are reported as `deadline_exceeded`. Up to
  `IOC_WEB_BATCH_CONCURRENCY` (default 3) of its IOCs run at once.

**Configuration env vars** (all optional):
`IOC_WEB_DEBUG`, `IOC_WEB_API_PREFIX`, `IOC_WEB_ENABLE_DOCS`,
`IOC_WEB_CORS_ALLOWED_ORIGINS`, `IOC_WEB_RATE_LIMIT_ENABLED`,
`IOC_WEB_RATE_LIMIT_PER_MIN`, `IOC_WEB_BATCH_RATE_LIMIT_PER_MIN`,
`IOC_WEB_IOC_RATE_LIMIT_PER_MIN`, `IOC_WEB_DAILY_IOC_QUOTA`,
`IOC_WEB_CLEAR_CACHE_PER_MIN`, `IOC_WEB_LOGIN_RATE_LIMIT_PER_MIN`,
`IOC_WEB_LOGIN_ACCOUNT_RATE_LIMIT`,
`IOC_WEB_REFRESH_RATE_LIMIT_PER_MIN`, `IOC_WEB_MAX_BODY_BYTES`,
`IOC_WEB_BATCH_DEADLINE_SECONDS`, `IOC_WEB_BATCH_CONCURRENCY`,
`IOC_WEB_TRUST_PROXY_HEADERS`,
`IOC_WEB_TRUSTED_PROXIES`.

**Response shape** (`POST /enrich`; the DTOs in `web/schemas.py` reject
unknown fields):

| Field | Content |
|-------|---------|
| `ioc`, `ioc_type` | Normalised IOC and its type |
| `risk` | `score`, `level`, `reasons`, `detection_confidence`, `breakdown`, `evidence_status` (`complete` / `partial` / `insufficient_data`), `provider_coverage` (`queried`, `responded`, `failed`, `not_found`), `unavailable_providers`, applied floors and URL signals |
| `providers[]` | `name`, `status` (`success`, `not_found`, `rate_limited`, `timeout`, `error`, `unsupported`), `data_summary`, `error`, `response_time_ms` |
| `mitre[]` | `tactic`, `technique_id`, `technique_name`, `description`, `basis`, `evidence` |
| `ai_analysis` | The rule-based summary (`source: "deterministic"`). `/enrich` and `/enrich/batch` never call Groq; an AI comment is requested separately with `POST /reports/{id}/ai-comment` and then has `source: "ai"` |
| `meta` | `from_cache`, `execution_time_ms`, `timestamp` |
| `report_id` | UUID when `save_report_format` was requested |

`data_summary` holds only allow-listed fields per provider (`web/mappers.py`),
for example Shodan `org`, `vulns_count`, `resolved_ip`; ZeroBounce
`status`, `sub_status`, `domain_age_days`, `mx_found`; VirusTotal `no_result_engines`; AbuseIPDB
`categories`. Report comments and service banners are never included. A real
zero stays `0`, a value the provider returned as unknown stays `null`, a field
the provider did not return is absent, and a failed provider has `{}`; the UI
shows `null` and absent values as "—" (`tests/adapter/test_api_contract.py`).

Error texts (`providers[].error`, problem JSON `detail`, batch `message`) are
sanitised: values after secret names (`api_key=…`), Bearer/Basic credentials,
JWTs and key shapes such as `gsk_…`, `sk-…`, `gh*_…` and `AKIA…` become
`***REDACTED***`.

`POST /enrich/batch` returns `results[]` (same shape as above), `errors[]`
(`ioc`, `error_type` — `validation_error`, `execution_error`,
`deadline_exceeded`, `unknown_error` — and `message`) and a `summary`
(`total`, `unique`, `success`, `failed`, `duplicates_removed`,
`deadline_exceeded`).

## Endpoints for signed-in accounts

Request and response details, error codes and the permission table are in the
[accounts API contract](../../tr/security/accounts-api-contract.md) (Turkish).

| Method | Path | Who |
|--------|------|-----|
| GET | `/auth/registration` | public |
| POST | `/auth/register`, `/auth/verify-email`, `/auth/resend-verification`, `/auth/forgot-password`, `/auth/reset-password` | public |
| POST | `/auth/login/mfa` | second step of a sign-in with two-factor enabled |
| POST, DELETE | `/me/password`, `/me/email`, `/me/email/confirm`, `/me/role-request`, `/me/sessions/revoke`, `/me` (delete) | the account owner |
| GET, POST | `/me/mfa`, `/me/mfa/setup`, `/me/mfa/activate`, `/me/mfa/disable` | the account owner |
| GET, POST, DELETE | `/me/provider-keys`, `/me/provider-keys/{provider}`, `/me/provider-keys/{provider}/check` | `user`, `analyst` |
| GET, POST | `/me/provider-usage`, `/me/provider-usage/{provider}/refresh` | the account owner |
| POST | `/reports/{report_id}/ai-comment` | the report's owner (`user`, `analyst`) |
| GET | `/me/ai-quota` | `user`, `analyst` |
| GET, POST | `/announcement`, `/announcements`, `/announcements/read` | every signed-in account |
| PUT, DELETE | `/admin/announcement`, `/admin/announcements/{id}` | manager |
| GET, POST, DELETE | `/admin/users…` | administrators, by level |
| GET | `/admin/audit` | administrators; `/admin/audit/export` system administrator |
| GET, PUT | `/admin/system`, `/admin/ai`, `/admin/settings/registration`, `/admin/settings/ai` | system administrator |

## Whose provider keys are used

| Caller | Provider keys | AI comment |
|--------|---------------|------------|
| Signed-in `user` / `analyst` | Only the account's own verified keys; the server keys are never a fallback (403 `provider-key-required`) | On request, with the server's `GROQ_API_KEY` |
| Administrator | None: administrators cannot analyse (403 `admin-analysis-not-allowed`) | — |
| `X-API-Key` client, local no-login demo | The server's keys from the environment | Not available |
| CLI | The keys in the environment / `.env` | Automatic when `GROQ_API_KEY` is set |

The rule lives in `web/api/provider_credentials.py`.
