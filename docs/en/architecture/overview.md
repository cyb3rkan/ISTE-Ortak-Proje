# Architecture Overview

## 1. Overview

IOC Enricher enriches IPv4/IPv6 addresses, domains, URLs, MD5/SHA1/SHA256
hashes and e-mail addresses with up to six threat-intelligence providers
(VirusTotal, AbuseIPDB, Shodan, AlienVault OTX, CrowdSec, ZeroBounce),
computes a deterministic 0–100 risk score with an explicit evidence status,
maps signals to MITRE ATT&CK and can add an optional AI narrative (Groq).

It has three entry points that share one core pipeline:

- the **CLI** (`python -m ioc_enricher`);
- the **Python API** (`IOCEnricher`);
- the **web API** (FastAPI, `/api/v1`) with a **React frontend** served by
  nginx.

Design rules visible in the code:

- the score and the evidence are deterministic; the AI layer cannot change
  them;
- a failing, slow or rate-limited provider is reported in its result and the
  enrichment continues;
- missing evidence is reported as such (`partial`, `insufficient_data`,
  `not_found`), never as "clean";
- secure defaults in the web layer (no authentication configured → protected
  routes refuse to work).

---

## 2. High-level view

```
 Browser ── nginx (frontend image, :8080) ──/api/──► FastAPI backend (:8000)
                                                         │
 CLI (cli/main.py) ─────────────┐                        ▼
 Python API ────────────────────┼────────────►  EnrichmentService (web/service.py)
                                ▼                        │
                        IOCEnricher (enricher.py) ◄──────┘
                                │
   sanitize_ioc + IOCValidator ─┤
   Cache (hit → rebuilt result) ┤
   ProviderAggregator ──────────┼──► VirusTotal · AbuseIPDB · Shodan
     (worker pool, deadline)    │    AlienVault OTX · CrowdSec · ZeroBounce
   RiskScorer ──────────────────┤
   MITREMapper ─────────────────┤
   AIAnalyzer (optional) ───────┼──► Groq (HTTPS)
   Cache.set / ReportGenerator ─┘
```

Docker (`docker/docker-compose.yml`): `frontend` (nginx, host port 3000 →
8080), `backend` (FastAPI on 8000, reachable only on the compose network) and
`redis` (shared rate limits and refresh-token revocation, no persistence).

---

## 3. Components

| Component | Module | Responsibility |
|---|---|---|
| `IOCEnricher` | `enricher.py` | Pipeline orchestrator, Python API |
| `sanitize_ioc`, `IOCValidator` | `core/validator.py` | Refang, detect the type, validate |
| `ProviderAggregator` | `core/aggregator.py` | Bounded worker pool, per-IOC deadline |
| `BaseProvider` + providers | `providers/` | HTTPS requests, rate limit, retries, circuit breaker, parsing |
| `RateLimiter` | `utils/rate_limiter.py` | Token buckets per provider key (by its digest), shared by the process |
| `RiskScorer` | `core/scoring.py` | Deterministic score, reasons, evidence status, coverage |
| `MITREMapper` | `mitre/mapper.py` | Signal-to-technique heuristics |
| `AIAnalyzer` | `core/analyzer.py` | Optional Groq narrative, reply validation, deterministic fallback |
| `Cache` | `utils/cache.py` | JSON file cache with TTL, schema version and size cap |
| `ReportGenerator` | `reports/generator.py` | Terminal, table, Markdown, JSON, NDJSON output and report files |
| `Config` | `utils/config.py` | Environment configuration, `.env` loading |
| Logger | `utils/logger.py` | Masked, rotating logs with IOC fingerprints |
| `create_app` | `web/api/app.py` | FastAPI app, settings validation, middleware, routers |
| `EnrichmentService` | `web/service.py` | Web calls into `IOCEnricher`, batch budget, report saving |
| DTOs and mappers | `web/schemas.py`, `web/mappers.py` | Response contract (`extra="forbid"`), error sanitising |
| `ReportStore` | `web/report_store.py` | Web reports: UUID names, retention |
| Security | `web/api/security/` | API keys, JWT, CSRF, password hashing, policies |

---

## 4. Pipeline

```
raw string ─► sanitize_ioc ─► IOCValidator ─► Cache.get ──hit──► rebuilt result
                                                 │ miss
                                                 ▼
                         ProviderAggregator.query (eligible providers only)
                                                 ▼
                         RiskScorer.score ─► MITREMapper.map ─► AIAnalyzer (optional)
                                                 ▼
                         EnrichmentResult ─► Cache.set ─► report (optional)
```

Step-by-step details, cache-hit behaviour and the Python API:
[Enrichment Engine](../features/enrichment-engine.md).

---

## 5. Concurrency and time bounds

- Each `IOCEnricher` owns one `ProviderAggregator` with a worker pool of
  `MAX_CONCURRENT_REQUESTS` threads (default 24), shared by all of its
  enrichments; the CLI and the web service each use one enricher.
- Every IOC has a provider-phase deadline, `IOC_DEADLINE_SECONDS` (default
  60): unanswered providers become `timeout`, queued calls are cancelled, and
  a running call's waits and HTTP timeouts are shortened to the deadline.
- Rate limiting is per provider key (one user's quota or 429 never holds
  back another) and shared by the process; waits are bounded by
  `RATE_LIMIT_MAX_WAIT_SECONDS` and the deadline; HTTP 429 pauses only that
  key without sleeping the caller.
- CLI `--file` and `enrich_batch()` process IOCs one after another. The web
  batch runs up to `IOC_WEB_BATCH_CONCURRENCY` (default 3) at once and stops
  starting new IOCs after `IOC_WEB_BATCH_DEADLINE_SECONDS`.

Details: [Rate Limiter, Timeouts and Circuit Breaker](../features/rate-limiter.md).

---

## 6. Provider contract

```
BaseProvider (providers/base.py)
├── SUPPORTED_IOC_TYPES: frozenset[IOCType]   — what the provider answers
├── supports(ioc_type) -> bool                — used by the aggregator
├── _get_headers() -> dict                    — authentication headers
├── _request(method, url, params=…, json_body=…) -> ProviderResult
│       HTTPS only, rate limit, deadline, retries, circuit breaker, JSON check
└── lookup_ip / lookup_domain / lookup_url / lookup_hash / lookup_email (value: str)
        default: an `unsupported` result
```

The aggregator calls the method for the IOC type (`lookup_ip` for IPv4 and
IPv6, `lookup_hash` for MD5/SHA1/SHA256) on every configured provider whose
`SUPPORTED_IOC_TYPES` contains it.

---

## 7. Web layer

Middleware, outermost first: request body limit → request id → security
headers → request logging → rate limiting (when enabled) → CORS → GZip.
Routers under `/api/v1`: `health`, `auth` (sign-in, registration), `me`
(account, two-factor, own provider keys, usage), `enrich`, `providers`,
`cache`, `reports` (with the AI comment), `announcement` and `admin`. Responses are built from DTOs that reject unknown fields; errors
are sanitised before they leave the API. Configuration, authentication and
the endpoint list are documented in [Web API](../web/api.md),
[Authentication](../web/authentication.md)
and [`SECURITY.md`](../../../SECURITY.md).

---

## 8. Failure handling

| Failure | Behaviour |
|---|---|
| Provider HTTP 500/502/503/504 or connection error | Up to 2 retries with exponential backoff (read timeouts are not retried), then `error` / `timeout` |
| Provider HTTP 429 | Provider paused (`Retry-After`, 1–3600 s, default 60); result `rate_limited` |
| No rate-limit slot within the wait budget | Request not sent; `rate_limited` |
| Provider timeout or no answer by the IOC deadline | `timeout` |
| Repeated transient failures | Circuit opens after 5; half-open trial after 60 s |
| Provider rejects the key (HTTP 401) | `error`; provider not called again for 300 s |
| All providers unavailable | Score from no evidence; `insufficient_data` |
| Invalid IOC | `ValueError` before any provider call (web API: validation error) |
| Unreadable cache entry | Dropped; fresh enrichment |
| AI failure or rejected reply | Deterministic analysis with an audit trail |

---

## 9. Performance

The repository contains no benchmark results, so no typical latencies are
given here. The bounds are the deadlines in section 5, the AI timeout
(`GROQ_TIMEOUT_SECONDS`, default 30) and the provider pacing (for example
VirusTotal's public-API rate of 4 requests per minute).

---

## 10. Related

- [Enrichment Engine](../features/enrichment-engine.md)
- [IOC Validation](../features/ioc-validation.md)
- [Risk Scoring](../scoring/risk-scoring.md)
- [MITRE Mapping](../features/mitre-mapping.md)
- [Cache System and Report Retention](../features/cache-system.md)
- [Rate Limiter, Timeouts and Circuit Breaker](../features/rate-limiter.md)
- [AI Analysis](../features/ai-analysis.md)
- [Provider Overview](../providers/overview.md)
- [Security Considerations](../security/considerations.md)
