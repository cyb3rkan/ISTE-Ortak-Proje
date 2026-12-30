# Security Considerations

## 1. Overview

This page describes the security controls implemented in the code, their
limits, and what remains the operator's job. It is not a compliance
statement: the repository contains no evidence about legal compliance
(GDPR/KVKK or similar), provider data retention, provider quotas or the
security of a particular production deployment.

Reporting vulnerabilities and the web API's authentication model are covered
in the root [`SECURITY.md`](../../../SECURITY.md).

---

## 2. Assets and threats

| Asset | Where |
|---|---|
| Provider and Groq API keys, JWT secret, web API keys, admin password hash | Environment variables or a development `.env` file |
| IOCs under investigation | Memory, cache files, report files, provider and AI requests |
| Provider results | Memory, cache files, report files |
| Reports | `<REPORTS_DIR>/` (CLI) and `<REPORTS_DIR>/web/` (web API) |
| Logs | `LOG_FILE` (default `logs/ioc_enricher.log`, relative to the working directory; empty disables the file) and stderr |

| Threat | Vector |
|---|---|
| Key theft | `.env` or log exposure, shell history, screenshots |
| Hostile IOC or provider content | Control/bidi characters, markup, oversized values, prompt injection into the AI layer |
| Investigation disclosure | IOCs sent to third-party providers and the AI provider |
| Local tampering | Write access to the cache or report directories |

---

## 3. Secrets

### Storage

- Keys are read from the environment or from a `.env` file in the current
  directory only (`IOC_ENRICHER_DOTENV=<path>` selects a file,
  `IOC_ENRICHER_DOTENV=0` disables loading). Values already in the
  environment win. Keys are never CLI arguments.
- `.env`, `../../../frontend/.env.local` and `.env.*.local` are in `.gitignore`. Restrict the
  file: `chmod 600 .env` (Linux/macOS).
- `.env.example` leaves every secret empty; `tests/security/test_example_config.py`
  checks it and keeps literal JWT secrets out of `README.md` and
  `docker/README.md`.

### Transport to providers

| Provider | How the key is sent |
|---|---|
| VirusTotal | `x-apikey` header |
| AbuseIPDB | `Key` header |
| AlienVault OTX | `X-OTX-API-KEY` header |
| CrowdSec | `x-api-key` header |
| ZeroBounce | `api_key` POST form field (never in the URL) |
| Shodan | `key` **URL query parameter** (the Shodan API requires it) |
| Groq | `Authorization: Bearer` header |

The application log masks URL query strings, so the Shodan key does not reach
the application log; it is, however, part of the request URL that any
TLS-intercepting proxy on the path can see.

### Rotation

The repository does not record that any key has been rotated. If a key may
have been exposed (committed, logged, shared in a screenshot or transcript):
revoke it at the provider, issue a new one, update the environment or secret
store, and restart the services. Changing `IOC_WEB_JWT_SECRET_KEY`, the
bootstrap admin password hash or username invalidates every issued access
and refresh token, so all users sign in again. See
[`docs/SECRET_MANAGEMENT.md`](../../SECRET_MANAGEMENT.md).

---

## 4. Log hygiene

Every record of the `ioc_enricher` logger is sanitised when it is created,
whichever handler writes it (`utils/logger.py`):

| Pattern | Logged as |
|---|---|
| `<name>=<value>` / `<name>: <value>` for api_key, apikey, x-apikey, groq/openai api key, token, access/refresh token, secret, password, passwd, authorization, key — any value length | `<name>=***REDACTED***` |
| `Bearer …` / `Basic …` credentials | `<scheme>=***REDACTED***` |
| JWT-shaped strings (`eyJ….….…`) | `<token>` |
| E-mail addresses | `<email>` |
| URL credentials / query string / fragment | `https://<redacted>@host`, `?<redacted>`, removed |
| Exceptions | A sanitised traceback |

IOCs are logged as a keyed fingerprint such as `ipv4#cc383ad6a3dc` (HMAC with
a random per-process key): the same IOC can be correlated within one run, not
across restarts, and the fingerprint cannot be reversed with a dictionary of
likely IOCs.

Limits:

- Masking is pattern-based: a secret printed without one of these shapes
  (for example a bare key in free text) is not recognised.
- Beyond the `ioc_enricher` namespace only two sources are rewritten:
  `urllib3` / `requests` records get the same masking plus request paths
  replaced by `/<redacted>` (a urllib3 retry warning names the provider path
  with the IOC and Shodan's `key=`), and uvicorn's access line gets the
  access-log rules (client as keyed pseudonym, report ids cut to 8 hex
  digits, secret-shaped query values masked). Other libraries' records are
  not processed.
- Client IPs in the web access logs are keyed HMAC pseudonyms: stable across
  restarts with `IOC_WEB_ACCESS_LOG_IP_KEY`, otherwise per process.
- The log directory is created owner-only (`0700`, POSIX) when it does not
  exist; the log file itself gets the process umask.
- Colour codes are written only to an interactive terminal; `NO_COLOR`
  disables them.

Error messages returned by the web API pass through a separate sanitiser
(`web/mappers.py`) that also masks key shapes such as `gsk_…`, `sk-…`,
`gh*_…` and `AKIA…` and values after secret names of any length.

---

## 5. Input validation

`IOCValidator` runs before any provider call: recognised types only
(IPv4/IPv6, domain, URL, MD5/SHA1/SHA256, e-mail), at most 2048 characters
(domains 253), defanged notation reversed by fixed patterns (no `eval`, no
shell).

IOCs containing control, format (bidi overrides such as U+202E, zero-width,
BOM), surrogate or line/paragraph-separator characters are rejected; the
error does not echo the value. Ordinary Unicode in a URL stays valid.
Defanged notation is recognised in any letter case (`hXXp://`, `[DOT]`).
Provider and AI text is still neutralised on output (section 6), and the AI
prompt carries the IOC JSON-encoded.

---

## 6. Output safety

- **CLI:** terminal, table and Markdown output show ESC, BEL, CR, C1
  controls, bidi overrides and zero-width characters as visible escapes such
  as `\x1b`; JSON output escapes them, so decoded values are unchanged.
  Markdown reports also drop backticks and `<>` from provider and AI text,
  put it on one line, escape link, image, table and emphasis characters and
  defang URLs (`hxxps://`). See
  [CLI Usage](../cli/usage.md).
- **Web UI:** React escapes all text; `dangerouslySetInnerHTML` is not used
  and Markdown reports are shown as plain text. `revealInvisible`
  (`frontend/src/lib/safeRender.ts`) displays invisible characters as markers
  such as `[U+202E]`; copied and downloaded values stay raw.
- **AI output** is validated field by field and never changes the score or the
  evidence; see [AI Analysis](../features/ai-analysis.md).

---

## 7. Data at rest

| Data | Control | Operator action |
|---|---|---|
| Cache (`Config.CACHE_DIR`, `ioc_enricher/data/cache/` in a source checkout) | SHA-256 file names, owner-only directory and files (POSIX), schema checks, TTL and size cap | Keep the directory private; clear it before sharing a working copy |
| Web reports | UUID names, owner-only files (POSIX), retention `REPORT_RETENTION_DAYS` / `REPORT_MAX_TOTAL_MB` | — |
| CLI reports | No IOC in the name, never overwritten, owner-only (POSIX) | **Not pruned automatically** — delete them yourself |
| Logs | Masking (section 4), rotation `LOG_MAX_BYTES` × `LOG_BACKUP_COUNT` | Restrict the log directory; ship logs only to trusted systems |

Details: [Cache System and Report Retention](../features/cache-system.md).
`data/`, `reports/`, `logs/`, `*.log` and their `ioc_enricher/`
counterparts are in `.gitignore`.

---

## 8. Network

- Provider requests go to fixed HTTPS endpoints; a non-HTTPS URL is refused
  with an `error` result before anything is sent. TLS certificate
  verification is always on (`verify=True`). The Groq base URL must be
  HTTPS too.
- `requests` honours `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` from the
  environment.
- Retries, timeouts and the circuit breaker are described in
  [Rate Limiter, Timeouts and Circuit Breaker](../features/rate-limiter.md).

---

## 9. Third-party data transfer

Each configured provider receives the IOC value (or an identifier derived
from it, such as a URL id). Providers that are not configured are not called.
When the AI layer is enabled, Groq receives the IOC value and derived facts;
see [AI Analysis § Data sent to Groq](../features/ai-analysis.md). Set
`AI_PROVIDER=disabled` to keep enrichment data away from the AI provider.

Querying a provider can reveal investigation interest to that provider and
to anyone who can observe its query data. Review each provider's terms and
your organisation's data-handling rules before sending investigation data;
this project makes no statement about how providers store or use it.

---

## 10. Web API controls

| Control | Default | Notes |
|---|---|---|
| Authentication | Off | With neither API keys (`IOC_WEB_AUTH_ENABLED`) nor user login (`IOC_WEB_USER_AUTH_ENABLED`) configured, protected routes answer 503 and admin routes 403. |
| Unauthenticated development mode | Off | `IOC_WEB_DEV_ALLOW_UNAUTHENTICATED=true` requires `IOC_WEB_DEBUG=true`; it never opens admin routes. |
| JWT secret | — | Missing or placeholder secrets are always refused; weak ones in debug and, unless `IOC_WEB_REQUIRE_STRONG_JWT_SECRET_IN_PROD=false`, in production. |
| Web API keys | — | Placeholders are always ignored; weak keys in debug and, unless `IOC_WEB_REQUIRE_STRONG_API_KEYS_IN_PROD=false`, in production (403 like an unknown key). |
| User sessions | — | Tokens carry a fingerprint of the account's username and password hash: a new hash, username or JWT secret ends every session. |
| API docs | Debug only | `IOC_WEB_ENABLE_DOCS` overrides; `IOC_WEB_ALLOW_DOCS_WITHOUT_AUTH=false` disables them entirely. |
| CORS | `localhost`/`127.0.0.1` on ports 5173 and 3000 | `*` is dropped. |
| Rate limits | 30 enrich, 5 batch, 1 cache clear, 10 login, 30 refresh per minute | In memory, or shared through `IOC_WEB_REDIS_URL`. |
| Request body | 256 KiB | `IOC_WEB_MAX_BODY_BYTES`. |
| Proxy headers | Ignored | `IOC_WEB_TRUST_PROXY_HEADERS` + `IOC_WEB_TRUSTED_PROXIES`. |
| HSTS / secure refresh cookie | Off | Enable `IOC_WEB_HSTS_ENABLED` and `IOC_WEB_REFRESH_COOKIE_SECURE` behind HTTPS. |

Full reference: [Web API](../web/api.md), [Authentication](../web/authentication.md) and
[`SECURITY.md`](../../../SECURITY.md).

---

## 11. Provider trust

Provider answers are parsed into typed `ProviderResult.data` fields;
unexpected keys do not reach the scoring. The result is still only as good
as the provider data — which can be wrong, outdated or manipulated through
community submissions. `not_found` means "no evidence", not "clean". Do not
block or contain on IOC Enricher output alone.

---

## 12. Hardening checklist

```
[ ] .env is chmod 600, never committed; production uses a secret store or environment
[ ] Exposed or shared keys were revoked at the provider and replaced
[ ] Web API: authentication enabled, generated JWT secret and API keys, docs disabled in production
[ ] Behind HTTPS: IOC_WEB_HSTS_ENABLED=true, IOC_WEB_REFRESH_COOKIE_SECURE=true
[ ] Proxy headers trusted only for listed proxies
[ ] Cache, report and log directories private to the service account (not root)
[ ] CLI reports cleaned up; web report retention fits your policy
[ ] AI layer disabled where data-handling rules forbid sending IOCs to Groq
[ ] Separate keys for development and production; provider usage monitored
[ ] TLS verification left enabled; corporate proxy configured if required
```

---

## 13. Related

- [AI Analysis](../features/ai-analysis.md)
- [Cache System and Report Retention](../features/cache-system.md)
- [Rate Limiter, Timeouts and Circuit Breaker](../features/rate-limiter.md)
- [CLI Usage](../cli/usage.md)
- [Provider Overview](../providers/overview.md)
