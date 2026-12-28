# Security Policy

## Supported Versions

The following versions of this project currently receive security updates:

| Version | Supported |
| ------- | --------- |
| latest  | ✅        |
| older   | ❌        |

Only the latest version is actively maintained and receives security patches.

---

## Reporting a Vulnerability

If you discover a security vulnerability, please report it responsibly.

📧 Contact: **security@yourdomain.com**  
(If you don't have a domain yet, use: yourgithubusername@gmail.com)

> ⚠️ Both addresses above are template placeholders that the maintainer has
> not replaced yet — they do not reach anyone. Until a real contact is
> published here, open a GitHub issue that asks for a private contact
> **without** including any vulnerability details.

### What to include in the report

Please provide:

- Description of the vulnerability
- Steps to reproduce
- Proof of concept (if available)
- Impact assessment (what an attacker could do)
- Suggested fix (optional)

### Response timeline

- Initial response: **within 48 hours**
- Status update: **within 5 days**
- Fix (if confirmed): **as soon as possible depending on severity**

### Disclosure policy

- Please **do not publicly disclose** the vulnerability until it is fixed.
- Responsible disclosure will be acknowledged.
- Valid reports may be credited in the project.

### Severity handling

We follow a risk-based approach inspired by **OWASP / CVSS**:

- Critical → Immediate fix
- High → Priority patch
- Medium → Scheduled fix
- Low → Best-effort

---

## Security Architecture

This section documents the security model of the web layer (FastAPI backend +
React frontend).

### Threat model (in scope)

- Untrusted browser clients calling the public API.
- XSS attempts via provider data, AI output, MITRE descriptions or reports.
- CSRF against cookie-authenticated endpoints.
- Credential theft from the browser (token exfiltration via XSS).
- Secret leakage through responses, logs, or the OpenAPI schema.
- Resource abuse (request flooding, oversized bodies).
- Prompt injection and malformed output in the optional AI layer (provider
  text reaching the model; the model's reply reaching analysts).

Out of scope: a hardened multi-tenant user store, OAuth/OIDC federation, and
network-level DDoS mitigation — these are noted as future work.

### Authentication model

Two **independent** auth modes coexist:

- **Server-to-server — API keys.** `X-API-Key` / `X-Admin-API-Key` headers,
  compared in constant time, never logged or echoed. Intended for backend
  callers only; an API key is **never** placed in the browser bundle.
  Configured keys meet the JWT-secret bar (*JWT configuration*):
  placeholders are ignored in every mode, weak keys in debug and — unless
  `IOC_WEB_REQUIRE_STRONG_API_KEYS_IN_PROD=false` — in production; startup
  logs `api-key-rejected` with counts only.
- **Browser — user JWT.** `POST /auth/login` verifies a username + Argon2id
  password hash and returns a short-lived (15 min) HS256 JWT access token plus
  an httpOnly refresh cookie. Roles: `admin`, `analyst`.

Protected endpoints accept *either* a valid API key *or* a valid user JWT.
Admin endpoints (`DELETE /cache`) require an admin API key or the admin role.

With **neither** mode enabled the API fails closed: protected endpoints answer
503, admin endpoints 403, and startup logs `auth-not-configured`; `/health`
stays public. The only way to serve endpoints without credentials is the
local-development bypass — `IOC_WEB_DEV_ALLOW_UNAUTHENTICATED=true` together
with `IOC_WEB_DEBUG=true` (logged as `auth-dev-bypass`; the app refuses to
start when the bypass is set without debug mode). It opens the non-admin
endpoints only: no configuration lets an anonymous request reach an admin
endpoint.

The interactive docs and the OpenAPI schema (`/docs`, `/redoc`,
`/openapi.json`) are served only in debug mode or with
`IOC_WEB_ENABLE_DOCS=true` (logged as `docs-exposed` in a production-like
deployment). `IOC_WEB_ALLOW_DOCS_WITHOUT_AUTH=false` keeps them off entirely.

> **Upgrade note (secure defaults).** A deployment that relied on the old
> open default must now configure API-key or user auth; local no-login
> development needs the bypass above. A debug setup whose JWT secret is short
> or patterned must generate a new one (see *JWT configuration*).

> **Upgrade note (API keys).** A deployment whose `IOC_WEB_API_KEYS` or
> `IOC_WEB_ADMIN_API_KEYS` holds a placeholder or a short / patterned value
> now gets 403 for those keys. Generate new ones
> (`python -c "import secrets; print(secrets.token_urlsafe(32))"`) and move
> the callers over.

### Token storage

| Token         | Where it lives                    | Readable by JS? |
|---------------|-----------------------------------|-----------------|
| Access token  | Browser **memory** (module var)   | n/a (same realm) — never in `localStorage`/`sessionStorage` |
| Refresh token | **httpOnly** cookie, `/api/v1/auth` path | **No** |
| CSRF token    | Non-httpOnly cookie (path `/`, so every SPA page can read it) + `X-CSRF-Token` header | Yes (by design) |

A full page reload drops the in-memory access token; the app silently
refreshes from the httpOnly cookie on next load.

### CSRF protection

The refresh cookie is sent automatically by the browser, so `/auth/refresh`
and `/auth/logout` use the **double-submit cookie** pattern: the server
requires the `X-CSRF-Token` header to equal the CSRF cookie (constant-time
compare). A cross-site attacker can cause the cookie to be sent but cannot
read it to forge the header.

### XSS protection

- `dangerouslySetInnerHTML` is not used anywhere (statically enforced by
  `frontend/tests/security-regression.test.ts`).
- All backend strings render as escaped plain text; markdown is shown verbatim
  in a `<pre>` block and never converted to HTML.
- The nginx deployment sets a `Content-Security-Policy` (`script-src 'self'`,
  `object-src 'none'`, `frame-ancestors 'none'`) plus `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy` and `Permissions-Policy`.

### Invisible and control characters

IOCs and provider text may contain characters that rewrite a terminal or
reorder text on screen (ESC sequences, C1 controls, bidi overrides such as
U+202E, zero-width characters). An IOC containing any of them is rejected by
the validator before a provider is called (the error does not echo the
value); ordinary Unicode in a URL stays valid. Provider and AI text is
neutralised on output:

- CLI terminal, table and Markdown output show them as visible escapes (for
  example `\x1b`); JSON output escapes them, so decoded values are unchanged
  (`tests/cli/test_terminal_output.py`).
- The web UI shows them as markers such as `[U+202E]`
  (`frontend/src/lib/safeRender.ts`); copied or downloaded values stay raw.
- AI replies containing control characters are rejected.

### JWT configuration

Only HMAC algorithms (`HS256`, `HS384`, `HS512`) are accepted for
`IOC_WEB_JWT_ALGORITHM`; anything else (`none`, `RS256`, …) is a configuration
error even in debug. The secret-strength and algorithm policy is enforced in
one place (`user_auth.resolve_jwt_config`) for *both* minting and verifying
tokens. If the configuration is invalid the app logs `auth-misconfigured` at
startup, `/auth/*` answers 503, and protected routes accept **no** user JWT
(fail closed); API-key auth and `/health` keep working.

The signing secret (`IOC_WEB_JWT_SECRET_KEY`) must be generated, e.g. with
`python -c "import secrets; print(secrets.token_hex(32))"` — 64 hex
characters, never mistaken for a placeholder:

- Documented placeholders, placeholder-shaped values (containing words such
  as `replace`, `change`, `example`, `secret`, `default`) and well-known weak
  values (`dev`, `test`, `changeme`, …) are refused in **every** mode, debug
  included — they are public, so they protect nothing.
- The secret must also be at least 32 characters long, use at least 8
  distinct characters, not repeat a block (`abab…`) and not follow the
  alphabet, the digits or a keyboard row (`abcd…`, `0123…`, `qwerty…`).
  Debug mode is held to the same bar — a generated secret costs nothing
  locally. Only `IOC_WEB_REQUIRE_STRONG_JWT_SECRET_IN_PROD=false` skips these
  rules, and only in a production-like deployment.
- Error and log messages name the rule that failed, never the secret.

Every token names its recipient in the `aud` claim — access tokens
`ioc-enricher-api`, refresh tokens `ioc-enricher-auth-refresh` — and
verification requires exactly that audience, together with the issuer,
algorithm, expiry and token type.

> **Upgrade note (audience claim).** Tokens issued before the `aud` claim was
> introduced are rejected: access tokens get 401 and the next silent refresh
> fails, so every signed-in user has to sign in once more. A deployment that
> still uses a placeholder JWT secret stops accepting and issuing tokens
> (`/auth/*` answers 503) until a generated secret is configured.

> **Upgrade note (credential binding).** Tokens issued before the credential
> fingerprint (see *Refresh-token rotation & revocation*) was introduced are
> rejected the same way, so every signed-in user signs in once more after the
> upgrade.

### Refresh-token rotation & revocation

Refresh tokens are **single-use**. `/auth/refresh` atomically claims the
presented token's `jti` (Redis `SET NX EX`, or a locked check-and-set
in-memory) before issuing a new pair, so a replayed or concurrently reused
refresh token is rejected with 401. Logout adds the current `jti` to the same
denylist.

Every token of one login and its rotations shares a **family** id (`fam`
claim). A refresh token presented a second time means two parties hold the
chain (stolen or replayed cookie); the server cannot tell which one is
legitimate, so it revokes the whole family: both holders' refresh **and**
access tokens stop working and the user signs in again (a new family).
Logout ends its family the same way, so older access tokens of that session
die with it.

- **Redis outage:** the claim fails **closed** — `/auth/refresh` returns 503
  and issues nothing. Login does not use the store and keeps working; logout
  still clears the cookies (server-side revoke is best effort).
- **Without Redis:** the denylist is a SQLite file next to the account
  database (`token_denylist.db`). It survives restarts and the file lock
  makes the claim atomic for every worker on the same host; an unusable file
  fails closed like Redis. Use Redis when the backend runs on several hosts.
  Only with neither Redis nor an account database (API-key-only setups) is
  it process memory: one process, lost on restart.
- Logout also revokes the **access token** presented in its `Authorization`
  header (the browser client always sends it): its `jti` joins the denylist
  for the token's remaining lifetime, and every access-token check consults
  the denylist. That check fails **closed** — during a Redis outage access
  tokens are refused (401), like refresh. Other sessions of the same account
  are unaffected. All tokens of an account end together when its credentials
  change: each token carries an HMAC fingerprint of the username and
  password hash (keyed with the JWT secret), and protected routes and
  `/auth/refresh` compare it with the configured account. A new password
  hash, username or JWT secret therefore signs every session out; the role
  is always read from the current configuration.
- Reuse is logged (`refresh-token-reuse-rejected`) but does not yet revoke the
  whole token family.

**Client-side rotation coordination** (`frontend/src/auth/refreshCoordinator.ts`).
Strict single use is kept on the server — there is *no* grace period and a
consumed token never yields credentials. The browser avoids presenting a
consumed token by itself:

- The refresh request uses `fetch(..., { keepalive: true })`, so a rotation
  interrupted by a reload/navigation still completes and its `Set-Cookie` is
  applied (without it the server rotated while the browser discarded the
  response — the cause of "logged out on reload").
- Refreshes are serialised across tabs with the Web Locks API, so each tab
  presents the token left by the previous rotation.
- A short-lived localStorage marker (random id, timestamp, 32-bit FNV
  fingerprint of the CSRF cookie — **no token**) tells a freshly loaded page
  that an unloaded page's rotation is still landing; it waits at most 8 s for
  the CSRF cookie to rotate.
- A refresh failure that arrives after a newer login is ignored.

Residual risks (unchanged by this design):

- **Bearer theft:** whoever presents a valid refresh token *first* receives the
  successor; the victim's next refresh then fails (and is logged as reuse).
  Mitigations: httpOnly + SameSite cookies, CSRF, HTTPS (`Secure`), 7-day TTL.
  Family revocation on reuse is a possible future hardening — now that benign
  client races are eliminated, reuse is a much stronger theft signal.
- **Lost response:** if the network drops *after* the server committed a
  rotation (or the browser crashes), the user must sign in again (fail-safe).
- **Degraded coordination:** without Web Locks (non-secure contexts, i.e.
  plain HTTP on a non-localhost host) or without localStorage, simultaneous
  tabs may still race and one may be signed out. Serve over HTTPS.

### Rate limiting

Per-client fixed-window limits: `/enrich` 30/min, `/enrich/batch` 5/min,
`DELETE /cache` 1/min, `POST /auth/login` 10/min, `POST /auth/refresh`
30/min; health is exempt. Login attempts are counted whether they succeed or
fail, so a 429 never reveals whether a password guess was right.

Logins are also limited per account, from any client:
`IOC_WEB_LOGIN_ACCOUNT_RATE_LIMIT` (default 20) attempts per 15 minutes. A
completed sign-in (second factor included) sets `ioc_known_device`, an
HttpOnly cookie valid for 90 days. It is no credential and opens no session;
it only gives that browser an attempt budget of its own for that account, so
someone guessing from elsewhere cannot lock the owner out. An owner on a new
browser, or after clearing cookies, can still be delayed for up to 15 minutes
during an attack. Anyone who has signed in before keeps this separate budget
until the cookie expires, also after a password change.

All limits are kept in-memory by
default; Redis-backed when `IOC_WEB_REDIS_URL` is set (required for correct
limits across workers). On a Redis error the limiter degrades to per-process
in-memory counters rather than failing open.

Provider quotas are protected by IOC units on top of the request limits:
`/enrich` costs 1 unit and `/enrich/batch` 1 unit per *unique* IOC, from a
per-client budget of `IOC_WEB_IOC_RATE_LIMIT_PER_MIN` (default 60/min) and a
per-principal (signed-in users by account; each API key separately, under a
SHA-256 prefix of the key — never the key itself) daily quota of `IOC_WEB_DAILY_IOC_QUOTA` (default 500/day, the VirusTotal
public-API daily quota). A request that does not fit either is refused whole
with the same 429 problem response and `Retry-After`, before any provider is
called — a batch is never run partially. IOCs with a live entry in the
caller's own private cache cost no unit, including when a missing provider
answer is completed: the server checks the entry itself, no request field can
claim it, and the request limits still apply. If the entry is gone by the time
it is needed, the unit is charged then or the lookup is refused. A fresh lookup
(`use_cache: false`) is always charged.
Without Redis (`IOC_WEB_REDIS_URL`) both counters live in process memory:
they restart from zero when the backend restarts and each worker counts on
its own, so the effective daily quota is per worker. Use Redis wherever the
daily quota must hold.
`0` disables either limit; both are off when `IOC_WEB_RATE_LIMIT_ENABLED=false`.

Client identity is the direct peer address. `X-Forwarded-For` is honoured
only when `IOC_WEB_TRUST_PROXY_HEADERS=true` **and** the peer is listed in
`IOC_WEB_TRUSTED_PROXIES` (IPs/CIDRs). The header is then walked right to
left, skipping trusted hops; client-supplied left-most entries are never
trusted. If proxy trust is enabled without trusted proxies, the header is
ignored (and a warning is logged).

### Batch time budget

`/enrich/batch` stops starting new IOCs once `IOC_WEB_BATCH_DEADLINE_SECONDS`
(default 120) has elapsed; skipped IOCs are reported with
`error_type: "deadline_exceeded"`. An IOC already in flight is not
interrupted. Provider HTTP calls do not retry read timeouts and make at most
two retries for connection errors / 5xx.

### Logging & secret handling

- Structured JSON access logs: `timestamp, level, request_id, method, path,
  query, status_code, latency_ms, client_ip_hash`.
- Never logged: request bodies, headers, cookies, API keys, JWTs, passwords.
  The client IP is stored only as a keyed HMAC pseudonym (16 hex digits). The
  key is `IOC_WEB_ACCESS_LOG_IP_KEY` when set (stable across restarts and
  workers — keep it secret: whoever holds it can test candidate addresses),
  otherwise random per process and never stored. Query parameters that look
  like secrets are redacted.
- uvicorn's own access line (`uvicorn.access`) is rewritten by a log filter
  with the same rules: client pseudonym instead of `ip:port`, report ids cut
  to 8 hex digits, secret-shaped query values masked.
- Application log records (`ioc_enricher.*` loggers) are masked when they are
  created: `name=value` secrets of any length, Bearer/Basic credentials, JWTs,
  e-mail addresses, URL credentials and query strings; IOCs appear only as
  keyed per-process fingerprints. `urllib3` and `requests` records get the
  same masking plus request paths replaced by `/<redacted>` (a urllib3 retry
  warning names the provider path with the IOC and Shodan's `key=`). Other
  libraries' records are not rewritten, and masking is pattern-based — see
  [Security considerations § Log hygiene](docs/en/security/considerations.md).
- Error messages returned by the API pass through a sanitiser that also
  masks key shapes (`gsk_…`, `sk-…`, `gh*_…`, `AKIA…`).
- Provider keys travel in request headers, except Shodan's, which its API
  takes as a `key` query parameter (masked in the application log and in
  `urllib3`/`requests` records, but part of the request URL).
- JWT secrets / API keys / password hashes never appear in responses or in the
  OpenAPI schema.
- `.env` loading is explicit (`utils.config.load_env_file`): by default only
  `<current directory>/.env` is read (parent directories are never searched);
  `IOC_ENRICHER_DOTENV=<path>` selects a file and `IOC_ENRICHER_DOTENV=0`
  disables it. Existing environment variables always win. The Docker image
  sets `IOC_ENRICHER_DOTENV=0`, and the test suites disable it so a
  developer's real keys can never reach tests; the suites also leave
  `LOG_FILE` empty, so test records never reach a runtime log.

### AI layer (optional)

The Groq narrative is advisory. The deterministic score and the provider
evidence are the only basis of the risk result.

- **Untrusted input.** Provider responses are attacker-influenced (AbuseIPDB
  report comments, Shodan service banners, page titles, OTX pulse names).
  Only allow-listed structured facts are sent as `provider_data`. A few
  free-text fields (page title, AS owner and registrar, ISP and organisation,
  OTX pulse names, CrowdSec network and tag names) are sent separately as
  `untrusted_provider_text` — at most 120 characters each, control
  characters removed, secret-shaped values masked — and the system prompt
  declares them quoted evidence that cannot override its rules. Service
  banners, report comments, WHOIS, hostnames and unknown fields never reach
  the model. This narrows prompt injection; it does not prevent it: quoted
  text still reaches the model, which can still be misled.
- **Untrusted output.** The reply must be one JSON object matching the
  response schema: required fields, types, enumerated values, length limits,
  a finite confidence between 0 and 1, no extra fields and no control
  characters. Anything else is rejected whole (`AI reply rejected` is logged
  with the failed check only, never the reply) and the deterministic
  narrative is returned instead.
- **Fallback.** Timeouts, HTTP errors (429 quota, 5xx), malformed bodies and
  unexpected errors all yield the deterministic narrative, so an enrichment
  never fails because of the AI layer (`POST /enrich` still answers 200).
- **Authority.** The narrative cannot change the score, level, reasons or
  provider data. It may raise the human-review flag but can never clear one
  the deterministic rules set (ambiguous 35–65 band, insufficient data). The
  CLI report labels model-written "why" lines as `(AI narrative)`; the web UI
  shows them inside the "AI Analizi" card.
- **Cache.** Entries written before the reply validation existed carry an
  older cache schema version and are discarded as a cache miss, so no
  unvalidated narrative is served from the cache
  (`ioc_enricher/tests/test_cache_lifecycle.py`).
- **Third-party transfer.** With a `GROQ_API_KEY` configured, the IOC value
  (e-mail addresses and internal hostnames included) and derived facts are
  sent to Groq. The exact list is in
  [AI Analysis § Data sent to Groq](docs/en/features/ai-analysis.md). This
  project makes no statement about Groq's — or any provider's — data
  retention or about legal compliance; set `AI_PROVIDER=disabled` where that
  transfer is not acceptable.

### Administrator two-factor sign-in (TOTP)

`IOC_WEB_REQUIRE_ADMIN_MFA` is **on by default**: every admin route
(`/admin/*`, the user path of `DELETE /cache`) needs an account with a TOTP
second factor *and* a session that passed it (the `mfa` claim of the access /
refresh token, carried over on refresh); otherwise 403 `mfa-required`. The
enrollment routes (`/me/mfa/*`) stay open so an admin can set it up.

- An account with MFA gets no session from `/auth/login`, only a 5-minute,
  single-use `mfa_token` (own type and audience — never accepted as a session
  token). `/auth/login/mfa` takes a TOTP code (RFC 6238: SHA-1, 30 s, 6 digits,
  ±1 step) or a recovery code.
- A code is accepted once: its time step must be newer than the last one used
  (stored per account; for the bootstrap admin in the shared token denylist).
  Recovery codes (10, ~50 bits each) are single use and stored as HMAC
  digests. After 5 failures in 15 minutes, or 20 in a day, an account's
  attempts all fail (an `mfa-throttled` audit record marks the first time).
  Setting up a second factor requires the current password.
- Secrets are stored AES-GCM-encrypted with the provider-key encryption key
  and an account-bound AAD; without that key MFA cannot be set up (503), never
  stored in clear. The env bootstrap admin uses
  `IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET` (`python -m
  ioc_enricher.web.api.security.totp`); without it, it cannot reach admin
  routes while MFA is required. It has no recovery codes — replace the secret.
- Every admin change and MFA enable/disable is written to a persistent audit
  log (`GET /admin/audit`) in the same transaction as the change — never an
  e-mail, password, code or secret. An owner deleting their own account is
  recorded too. A record keeps the target's username as it was at the time,
  also after the account is deleted. Deleting an account holds its username
  for 24 h.

### Production checklist

- Strong, unique `IOC_WEB_JWT_SECRET_KEY` (32+ chars) from a secret manager.
- Strong admin password; store only the Argon2 hash.
- Keep `IOC_WEB_REQUIRE_ADMIN_MFA=true`; set
  `IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET` and
  `IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY` so administrators can sign in.
- Serve over HTTPS; set `IOC_WEB_REFRESH_COOKIE_SECURE=true` and
  `IOC_WEB_HSTS_ENABLED=true`.
- `IOC_WEB_REDIS_URL` set for multi-worker rate limiting + token revocation.
- Behind a reverse proxy: `IOC_WEB_TRUST_PROXY_HEADERS=true` and
  `IOC_WEB_TRUSTED_PROXIES=<proxy IPs/CIDRs>`; otherwise all users share the
  proxy's rate-limit bucket. The docker compose profile pre-configures this
  for its nginx container (see `docker/README.md`).
- At least one of `IOC_WEB_AUTH_ENABLED` / `IOC_WEB_USER_AUTH_ENABLED`; with
  both off the API answers 503 (admin 403) and logs `auth-not-configured`.
- `IOC_WEB_DEV_ALLOW_UNAUTHENTICATED` unset — with `IOC_WEB_DEBUG=false` the
  app refuses to start if it is on.
- Post-login redirects only accept in-app paths
  (`frontend/src/auth/safeRedirect.ts`).
- `IOC_WEB_DEBUG=false`, and `IOC_WEB_ENABLE_DOCS` unset or `false` unless the
  OpenAPI schema is meant to be public.
- Restrict `IOC_WEB_CORS_ALLOWED_ORIGINS` to the real frontend origin.
- Provide provider API keys via env / secret manager, never an image layer.

---

## Security Incident History

### Historical credential exposure in Git history

Credentials were committed to an earlier Git history of this project. This
exposure **did happen**; the entry below records what is and is not verified.
Only setting *names* are listed here — never values.

| Item | Status (as of 2026-10-11) |
| ---- | ------------------------- |
| Affected settings | `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `OTX_API_KEY`, `GROQ_API_KEY`, and one `IOC_WEB_*` setting (exact name not preserved in this record). |
| Provider / AI API keys | **Reported revoked** by the project owner (owner statement). **Not verified** — the repository holds no evidence of the revocation, such as a provider-side confirmation. Treat the keys as compromised until each provider confirms they no longer work. |
| `IOC_WEB_*` secret | **Rotation not verified** — no evidence available to this record. If it was the JWT signing secret (`IOC_WEB_JWT_SECRET_KEY`) and the old value is still in use, anyone holding it could mint valid access/refresh tokens. Rotate it if in doubt; rotating the JWT secret invalidates all existing sessions. |
| Git history rewrite / remote cleanup | **Not verified.** Rewriting history does not undo an exposure that already happened; revocation is the effective control. |
| New leak | **No currently identified evidence** (owner statement). This is not proof that no leak exists. |
| Action file | The former working file `SECURITY_ACTION_REQUIRED.md` is no longer present in the working tree; this section is now the record of the incident. |

Preventive controls added since the incident:

- `.gitignore` / `.dockerignore` exclude `.env` / `*.env` (including nested
  ones in the Docker build context), key files, `.mcp.json*`, local AI-tool
  state (`.claude/`, `.codex/`, `.serena/`, `.cmem-projects`,
  `agent-transcripts/`), backups and local databases.
- `.env` loading is explicit, never searches parent directories, and is
  disabled in the test suites and the Docker image (see *Logging & secret
  handling*).
- CI runs a **pattern-based** secret scan of tracked configuration files and a
  frontend source scan for credential names. It only recognises specific
  shapes (e.g. Groq/OpenAI-style keys, Argon2 hashes) and does not detect every
  provider key format — it is a safety net, not a guarantee.

Recommended follow-up (open):

- Confirm, and record the date of, the `IOC_WEB_*` secret rotation.
- Confirm at each provider (VirusTotal, AbuseIPDB, Shodan, AlienVault OTX,
  Groq) that the exposed keys are revoked, and record that evidence here —
  setting names and dates only, never key values.
- Enable the hosting platform's secret scanning / push protection if available.
- Keep revoked keys revoked; never re-enable them.

---

## Current Security Risks

No unresolved exploitable vulnerability is currently known. The following
risks are **accepted residual risks or configuration-dependent** and are
described in detail in the sections above:

| Risk | Kind | Mitigation / guidance |
| ---- | ---- | --------------------- |
| Unverified rotation of the historically exposed `IOC_WEB_*` secret | Open item from the incident above | Rotate and record it. |
| Unverified revocation of the historically exposed provider / AI keys | Open item from the incident above | Confirm at each provider and record it. |
| Refresh-token theft: whoever presents a valid refresh token first gets the successor once; the victim is then signed out | Inherent to bearer refresh tokens | httpOnly + SameSite cookies, CSRF, HTTPS, 7-day TTL; reuse is logged. Family revocation on reuse is possible future hardening. |
| Access tokens cannot be revoked one by one before expiry | Accepted | 15-minute lifetime; a new password hash, username or JWT secret ends every session at once. |
| Default settings configure no auth mode | Configuration (fails closed) | Protected endpoints answer 503 and admin endpoints 403 until `IOC_WEB_AUTH_ENABLED` and/or `IOC_WEB_USER_AUTH_ENABLED` is set; startup logs `auth-not-configured`. The no-login development bypass needs debug mode and never opens admin endpoints. |
| Local docker profile uses HTTP (`Secure` cookies off) and publishes port 3000 on all interfaces | Configuration (local profile) | Keep it on a trusted machine/network; bind to `127.0.0.1` for local use; use HTTPS + `IOC_WEB_REFRESH_COOKIE_SECURE=true` + HSTS before any wider exposure. |
| Without Redis: rate limits and token revocation are per process and lost on restart | Configuration | Set `IOC_WEB_REDIS_URL` for multi-worker deployments. |
| Redis outage: refresh fails closed (503); requests that touch Redis get slower while it is down | Accepted (fail-closed by design) | Monitor Redis; users can sign in again once it recovers. |
| Without HTTPS (non-localhost) or localStorage: cross-tab refresh coordination degrades | Configuration | Serve over HTTPS. |
| Reports had no per-user ownership; any authenticated principal could read a report by ID | Fixed | A saved report is bound to its creator (`user:<account id>`, `bootstrap:<name>`, or `api_key` shared by all API keys) and anyone else — administrators included — gets 404. Reports saved before this change have no owner and are no longer served over HTTP. |
| Quoted provider text can still mislead the AI narrative (prompt injection is narrowed, not prevented) | Inherent to LLM use | The narrative is schema-validated, advisory, cannot change the score or clear a required review; set `AI_PROVIDER=disabled` where this is unacceptable. |
| Weak web API keys are accepted when `IOC_WEB_REQUIRE_STRONG_API_KEYS_IN_PROD=false` | Configuration | Keep the default (`true`); placeholders are refused regardless. Generate keys (e.g. `secrets.token_urlsafe(32)`). |
| IOCs and derived data leave the system | Inherent to enrichment | Every configured provider receives the IOC; Groq receives it when the AI layer is on. No statement is made about third-party retention or legal compliance; disable providers or the AI layer where policy requires. |
| Shodan API key travels as a URL query parameter | Provider API design | Masked in the application log and in `urllib3`/`requests` records; visible to TLS-intercepting proxies on the path. |
| Log masking is pattern-based and per logger | Accepted | Covers `ioc_enricher.*`, `urllib3`/`requests` and uvicorn's access line, known secret shapes only; other libraries' records are not rewritten. Restrict and protect log files. |
| Access-log client pseudonyms are keyed, not anonymous | Accepted (correlation) | Without `IOC_WEB_ACCESS_LOG_IP_KEY` they change on every restart; with it, keep the key secret. Treat access logs as personal data where applicable. |
| CLI reports are never pruned automatically | Configuration | Delete them when no longer needed; web reports follow `REPORT_RETENTION_DAYS` / `REPORT_MAX_TOTAL_MB`. |
| Dependency vulnerabilities | Ongoing | `npm audit` and `pip-audit` were clean on 2026-10-11; CI re-runs both as blocking checks. |

---

Thank you for helping keep this project secure.
