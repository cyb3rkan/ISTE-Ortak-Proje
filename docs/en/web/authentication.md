# Authentication

Two independent modes: API keys for server-to-server callers and JWT sessions
for the browser. See also [Web API](api.md) and [SECURITY.md](../../../SECURITY.md).

## API Security — API Key auth

Both auth modes are off by default, and then the API is **closed**: protected
endpoints answer 503 and admin endpoints 403 (startup logs
`auth-not-configured`). Turn a mode on with environment variables — no `.env`
file is created or required. For local development only, `IOC_WEB_DEBUG=true`
plus `IOC_WEB_DEV_ALLOW_UNAUTHENTICATED=true` serves the non-admin endpoints
without a key; admin endpoints stay closed, and the app refuses to start if
the bypass is set without debug mode.

> ⚠️ **What this is.** The API-key system below is a minimum-viable server-to-
> server / local-demo gate. It is **not** a user-facing authentication system.
> A public React frontend deployed in production must **never** ship the key
> inside its bundle; use a real JWT / session / OAuth flow there. See
> "Production notes" below.

**Enable auth (PowerShell, Windows):**

```powershell
$env:IOC_WEB_AUTH_ENABLED       = "true"
$env:IOC_WEB_API_KEYS           = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:IOC_WEB_ADMIN_API_KEYS     = python -c "import secrets; print(secrets.token_urlsafe(32))"
uvicorn ioc_enricher.web.api.app:app --reload
```

**Enable auth (Linux / macOS):**

```bash
export IOC_WEB_AUTH_ENABLED=true
export IOC_WEB_API_KEYS="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export IOC_WEB_ADMIN_API_KEYS="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn ioc_enricher.web.api.app:app --reload
```

Configured keys are held to the same bar as the JWT secret. Documented
placeholders (values containing words such as `change`, `example`,
`secret`, `replace`) are ignored in every mode; weak keys (shorter than 32
characters, repetitive or sequential) are ignored in debug mode and in
production unless `IOC_WEB_REQUIRE_STRONG_API_KEYS_IN_PROD=false`. A request
with an ignored key gets 403 like any unknown key (an admin route whose keys
are all ignored answers 403 "not configured"), and startup logs
`api-key-rejected` with counts and reasons, never the keys. Always generate
keys as above.

**Call a protected endpoint:**

```bash
curl -H "X-API-Key: $IOC_WEB_API_KEYS" \
     http://127.0.0.1:8000/api/v1/providers
```

**Admin cache clear (requires the *admin* header):**

```bash
curl -X DELETE "http://127.0.0.1:8000/api/v1/cache?confirm=true" \
     -H "X-Admin-API-Key: $IOC_WEB_ADMIN_API_KEYS"
```

**Auth env vars:**

| Variable                              | Default          | Purpose                                              |
|---------------------------------------|------------------|------------------------------------------------------|
| `IOC_WEB_AUTH_ENABLED`                | `false`          | Turn the gate on/off.                                |
| `IOC_WEB_API_KEYS`                    | (empty)          | Comma-separated list of API keys.                    |
| `IOC_WEB_ADMIN_API_KEYS`              | (empty)          | Comma-separated list of admin keys.                  |
| `IOC_WEB_REQUIRE_STRONG_API_KEYS_IN_PROD` | `true`       | `false` accepts weak keys outside debug mode; placeholders stay refused. |
| `IOC_WEB_API_KEY_HEADER_NAME`         | `X-API-Key`      | Header for the standard API key.                     |
| `IOC_WEB_ADMIN_API_KEY_HEADER_NAME`   | `X-Admin-API-Key`| Header for the admin API key.                        |
| `IOC_WEB_ALLOW_HEALTH_WITHOUT_AUTH`   | `true`           | When `false`, `/health` also requires a key.         |
| `IOC_WEB_ALLOW_DOCS_WITHOUT_AUTH`     | `true`           | When `false`, the docs are never served (authenticated docs are not supported). |
| `IOC_WEB_DEV_ALLOW_UNAUTHENTICATED`   | `false`          | Local development only (needs `IOC_WEB_DEBUG=true`): non-admin endpoints without a key. |
| `IOC_WEB_HSTS_ENABLED`                | `false`          | Set to `true` only behind HTTPS.                     |
| `IOC_WEB_HSTS_MAX_AGE`                | `31536000`       | HSTS `max-age` in seconds.                           |

**Endpoint scopes (`auth_enabled=true`):**

| Endpoint                       | Scope               | Header needed              |
|--------------------------------|---------------------|----------------------------|
| `GET /api/v1/health`           | public (default)    | none                       |
| `POST /api/v1/enrich`          | api_key             | `X-API-Key`                |
| `POST /api/v1/enrich/batch`    | api_key             | `X-API-Key`                |
| `GET /api/v1/providers`        | api_key             | `X-API-Key`                |
| `GET /api/v1/cache`            | api_key             | `X-API-Key`                |
| `DELETE /api/v1/cache`         | admin (+`confirm=true`) | `X-Admin-API-Key`     |
| `GET /api/v1/reports/{id}`     | api_key             | `X-API-Key`                |

**Production notes:**

- Treat API keys as secrets — never commit them, never put them in a frontend
  bundle, and rotate them on incident.
- Public React deploys must use a **real** auth system (JWT, session, OAuth);
  the API-key gate is acceptable for server-to-server callers only.
- Run behind HTTPS and set `IOC_WEB_HSTS_ENABLED=true`.
- Replace the in-memory rate limiter with a Redis-backed one before scaling
  beyond a single worker.
- `/docs` is off in production by default; set `IOC_WEB_ENABLE_DOCS=true` only
  if the OpenAPI schema is intentionally public (startup logs `docs-exposed`).
- Keep `DELETE /cache` admin-scoped; never relax it back to a normal API key.

## Browser user authentication (JWT)

For the browser frontend the API key is **not** the answer — a key shipped in
a JS bundle is public. Instead the backend provides a proper user-auth flow:

- **Short-lived JWT access token** — returned in the login response body and
  held only in browser **memory** (never `localStorage`/`sessionStorage`).
- **httpOnly refresh cookie** — long-lived, scoped to `/api/v1/auth`, not
  readable by JS. Used to transparently mint new access tokens.
- **CSRF protection** — a readable CSRF cookie is echoed back in an
  `X-CSRF-Token` header on `refresh`/`logout` (double-submit pattern).
- **Roles** — `user`, `analyst` (SOC) and `admin`. Administrators have two
  levels, and neither may analyse IOCs or save / check provider keys (403
  `admin-analysis-not-allowed`):
  - *Manager* (`manager`, a stored account with the admin role) — `user` and
    `analyst` accounts only: SOC requests, switching between these two roles,
    enable / disable, end sessions, password-reset e-mail, MFA reset; the
    announcement; audit records about those accounts and the announcement.
  - *System Administrator* (`system`, the env bootstrap admin) — makes an
    account an administrator and reverts it, runs the same account operations
    on administrator accounts only, deletes any account
    (`?release_username=true` frees the name at once instead of after 24 h),
    and has the system status, registration switch, cache and the full audit
    log with CSV export. Manager operations return 403
    `manager-admin-required`.

  SOC requests and announcements therefore need at least one manager, with MFA
  enabled unless `IOC_WEB_REQUIRE_ADMIN_MFA=false`.
- The existing API-key auth is **unchanged** and still works for
  server-to-server callers.

**Generate an admin password hash** (the plaintext is never stored or logged):

```bash
python -m ioc_enricher.web.api.security.password   # prompts; nothing is echoed
# -> prints the Argon2 hash (a password passed as an argument would stay in
#    the shell history)
```

**Enable user auth (Linux / macOS):**

```bash
export IOC_WEB_USER_AUTH_ENABLED=true
export IOC_WEB_JWT_SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
export IOC_WEB_BOOTSTRAP_ADMIN_USERNAME=admin
export IOC_WEB_BOOTSTRAP_ADMIN_PASSWORD_HASH='<paste the argon2 hash>'
uvicorn ioc_enricher.web.api.app:app --reload
```

**Auth endpoints (under `/api/v1/auth`):**

| Method | Path        | Notes                                                  |
|--------|-------------|--------------------------------------------------------|
| POST   | `/login`    | username/password -> access token + refresh/CSRF cookies |
| POST   | `/refresh`  | refresh cookie + `X-CSRF-Token` -> new access token    |
| POST   | `/logout`   | clears cookies; revokes the refresh token (Redis)      |
| GET    | `/me`       | current user (Bearer access token)                     |

When `IOC_WEB_USER_AUTH_ENABLED` is false the `/auth/*` routes return a safe
404; with a missing or refused JWT secret they return a safe 503.
Documented placeholders and well-known weak values are refused in every
mode, debug included. Otherwise weak secrets (shorter than 32 characters,
repetitive or sequential) are refused in debug mode and in production unless
`IOC_WEB_REQUIRE_STRONG_JWT_SECRET_IN_PROD=false` — keep it `true`.

Tokens are bound to the account they were issued for (an HMAC fingerprint
of the username and password hash, keyed with the JWT secret). Once the
backend runs with a new `IOC_WEB_BOOTSTRAP_ADMIN_PASSWORD_HASH` or username,
every access and refresh token issued before is refused (401) and users
sign in again; a role change applies to the next request. Tokens from a
version without this binding are refused as well, so every user signs in
once after upgrading.

**User-auth env vars:**

| Variable                               | Default            | Purpose                                  |
|----------------------------------------|--------------------|------------------------------------------|
| `IOC_WEB_USER_AUTH_ENABLED`            | `false`            | Turn browser JWT auth on.                |
| `IOC_WEB_JWT_SECRET_KEY`               | (none)             | HMAC signing secret — required, strong.  |
| `IOC_WEB_ACCESS_TOKEN_TTL_MINUTES`     | `15`               | Access token lifetime.                   |
| `IOC_WEB_REFRESH_TOKEN_TTL_DAYS`       | `7`                | Refresh token lifetime.                  |
| `IOC_WEB_REFRESH_COOKIE_SECURE`        | `false`            | `true` behind HTTPS.                     |
| `IOC_WEB_BOOTSTRAP_ADMIN_USERNAME`     | (none)             | Bootstrap login username.                |
| `IOC_WEB_BOOTSTRAP_ADMIN_PASSWORD_HASH`| (none)             | argon2 hash of the bootstrap password.   |
| `IOC_WEB_REDIS_URL`                    | (none)             | Enables Redis rate limit + token revoke. |
