# Docker deployment

This directory packages the IOC Enricher as a three-service stack:

| Service    | Image base        | Role                                          |
|------------|-------------------|-----------------------------------------------|
| `redis`    | `redis:7.4-alpine` | Rate-limit counters + refresh-token revocation |
| `backend`  | `python:3.12-slim-trixie` | FastAPI app (uvicorn), non-root         |
| `frontend` | `nginx:1.30-alpine` (built with `node:24-alpine`) | Static SPA + `/api` reverse proxy, non-root (uid 101) on container port 8080 |

Exact patch tags and image digests are pinned in `Dockerfile.backend`,
`Dockerfile.frontend` and `docker-compose.yml`; Dependabot proposes updates.

The frontend's UI auth mode is the build arg `PUBLIC_AUTH_MODE` (`jwt` |
`disabled`; it becomes `VITE_AUTH_MODE` in the bundle). The host port stays
`3000` (`3000:8080`).

## Secrets: which file holds what

Two git-ignored files feed the stack — never commit either:

| File | Read by | Holds |
|------|---------|-------|
| `docker/.env` | Compose itself (`--env-file docker/.env`), to fill the `${…}` values in `docker-compose.yml` | `IOC_WEB_JWT_SECRET_KEY`, `IOC_WEB_BOOTSTRAP_ADMIN_PASSWORD_HASH`; optionally `IOC_WEB_BOOTSTRAP_ADMIN_USERNAME` / `IOC_WEB_BOOTSTRAP_ADMIN_ROLE` (default `admin`) |
| `.env` (repository root, copied from `.env.example`) | the backend container (`env_file: ../.env`) — it must exist | provider API keys, AI settings, optional `IOC_WEB_AUTH_ENABLED` / `IOC_WEB_API_KEYS` / `IOC_WEB_ADMIN_API_KEYS` |

The JWT secret and the admin hash must come from `docker/.env` (or the
shell). The compose `environment:` entries take precedence over `env_file`,
so a value that exists only in the root `.env` is replaced by an empty one.

## Quick start

All commands run from the **repository root**.

```bash
# 1. Write a generated JWT secret and the admin password hash straight into
#    docker/.env. Nothing secret is printed: the password prompt does not
#    echo, and both values go to the file only.
python -c "import secrets; print('IOC_WEB_JWT_SECRET_KEY=' + secrets.token_hex(32))" >> docker/.env
printf "IOC_WEB_BOOTSTRAP_ADMIN_PASSWORD_HASH='%s'\n" \
  "$(python -m ioc_enricher.web.api.security.password)" >> docker/.env
chmod 600 docker/.env

# 2. Create the root .env from the example, then add provider keys to it
cp -n .env.example .env

# 3. Validate the compose file without printing the resolved secrets
docker compose --env-file docker/.env -f docker/docker-compose.yml config --quiet

# 4. Build + run
docker compose --env-file docker/.env -f docker/docker-compose.yml up -d --build

# Frontend:  http://localhost:3000
# Backend health (proxied): http://localhost:3000/api/v1/health

# 5. Tear down
docker compose --env-file docker/.env -f docker/docker-compose.yml down
```

- The hash is single-quoted because it contains `$` characters, which Compose
  would otherwise try to interpolate.
- Step 1 appends to `docker/.env`; when rotating, replace the existing lines
  instead of running it again.
- Do not hand-pick the secret. Placeholders are refused in every mode;
  values that are short (under 32 characters), repetitive or sequential are
  refused in debug mode and — unless
  `IOC_WEB_REQUIRE_STRONG_JWT_SECRET_IN_PROD=false`, which this compose file
  does not set — in production, so also in this stack.

> With a missing, placeholder or weak `IOC_WEB_JWT_SECRET_KEY` the backend
> still starts and `/api/v1/health` stays green, but `/api/v1/auth/*` answers
> 503 and no JWT is accepted until a generated secret is supplied. **Secrets
> are never baked into an image** — they are injected at runtime only.

## Images and runtime behaviour

| Image | Base (tag + digest pinned) | Notes |
|-------|----------------------------|-------|
| backend | `python:3.12.16-slim-trixie` | Installs `requirements/runtime.txt` with `--require-hashes`, builds the package wheel with the locked build tools, `pip check`; runs as the non-root `app` user; `IOC_ENRICHER_DOTENV=0` (configuration only from the container environment); port 8000 is exposed on `ioc-net` only, never published. |
| frontend | `node:24.22.1-alpine` (build) → `nginx:1.30.6-alpine` | `npm ci` from the lockfile; runs as uid 101 on port 8080; pid and temp files under `/tmp`; `add_header_inherit merge` (nginx ≥ 1.29.3) keeps the security headers in locations that add their own header (`tests/security/test_frontend_container.py`). |
| redis | `redis:7.4.12-alpine` | Started with `--save "" --appendonly no`: nothing is persisted. |

- **Named volumes keep the backend data.** `ioc-data` (`/app/data`, the
  cache), `ioc-reports` (`/app/reports`, web reports under `web/`) and
  `ioc-logs` (`/app/logs`) are Docker-managed volumes; no host directory is
  mounted. The compose file points the app at them
  (`IOC_ENRICHER_DATA_DIR`, `IOC_ENRICHER_REPORTS_DIR`, `LOG_FILE`), so they
  survive `up --build`. Retention still applies (cache TTL and size cap,
  `REPORT_RETENTION_DAYS` / `REPORT_MAX_TOTAL_MB`, log rotation), and
  `docker compose down -v` deletes the volumes. They contain investigation
  data: keep them private, and back them up or delete them according to
  your policy.
- Rate-limit counters and refresh-token revocations in Redis are lost when
  the Redis container restarts.
- The backend image's `HEALTHCHECK` calls `/api/v1/health` without
  credentials: keep `IOC_WEB_ALLOW_HEALTH_WITHOUT_AUTH=true` (the default) or
  the container is reported unhealthy.
- `.dockerignore` keeps `.env` files, logs, reports, `data/`, tests, docs,
  local AI-tool state and `agent-transcripts/` out of the build context.
- CI builds both images and validates the compose file
  (`docker compose config --quiet`); it does not start the stack or scan the
  images.

## Accounts, e-mail and users' own provider keys

All three are optional and read from the root `.env` (`env_file`):

| Variable | Effect |
|----------|--------|
| `IOC_WEB_REGISTRATION_ENABLED=true` | Public sign-up. New accounts always get the `user` role; a SOC (`analyst`) request waits for an administrator. |
| `IOC_WEB_SMTP_HOST`, `IOC_WEB_SMTP_FROM` (+ `_PORT`, `_SECURITY`, `_USERNAME`, `_PASSWORD`) | Verification / reset e-mails. Without host + from the API answers `email_delivery: "not_configured"` and new accounts cannot be verified. |
| `IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY` | AES-256-GCM key for users' own provider API keys (generate with `python -c "from ioc_enricher.web.api.security.provider_key_vault import generate_key; print(generate_key())"`). Keep it stable; empty = users cannot store keys. |

The account database is `/app/data/accounts.db` on the `ioc-data` volume, so
accounts survive image rebuilds; `docker compose down -v` deletes them.

**Local e-mail test inbox.** Run Mailpit on the host (it never relays mail)
and point the container at it:

```bash
docker run -d --name ioc-dev-mailpit -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025 axllent/mailpit
# root .env (development only):
#   IOC_WEB_SMTP_HOST=host.docker.internal
#   IOC_WEB_SMTP_PORT=1025
#   IOC_WEB_SMTP_SECURITY=none      # no credentials are sent; never use with a real SMTP account
#   IOC_WEB_SMTP_FROM=no-reply@ioc-enricher.test
```

Inbox: <http://127.0.0.1:8025>.

**Time budgets.** A single enrichment may take ~125 s on the backend
(providers 60 s + AI 30 s + one rate-limit retry). nginx waits 140 s for
`/api/v1/enrich` and 290 s for `/api/v1/enrich/batch`, the browser 150 s /
300 s; `IOC_WEB_BATCH_DEADLINE_SECONDS` is 120. Keep this order (backend <
nginx < browser) if you change any of them — a shorter proxy or browser
timeout discards results the backend already produced.

## Production hardening checklist

The default compose profile targets local HTTP. Before exposing publicly:

- [ ] Put the stack behind a TLS-terminating proxy / load balancer.
- [ ] Set `IOC_WEB_REFRESH_COOKIE_SECURE=true` (cookies over HTTPS only).
- [ ] Set `IOC_WEB_HSTS_ENABLED=true` (and confirm HTTPS everywhere first).
- [ ] Use a strong, unique `IOC_WEB_JWT_SECRET_KEY` from a secret manager.
- [ ] Use a strong admin password; rotate the hash periodically.
- [ ] Keep `IOC_WEB_ENABLE_DOCS=false` (set in the compose file; outside
      debug mode the docs are off by default as well).
- [ ] Never set `IOC_WEB_DEV_ALLOW_UNAUTHENTICATED`: it is for local
      development only, and with the compose stack's `IOC_WEB_DEBUG=false`
      the backend refuses to start.
- [ ] Restrict `IOC_WEB_CORS_ALLOWED_ORIGINS` to your real frontend origin.
- [ ] Scale `backend` to multiple workers — Redis makes rate limiting and
      token revocation correct across them.
- [ ] Reverse-proxy trust (pre-configured): `ioc-net` is pinned to
      `${IOC_NET_SUBNET:-172.28.0.0/24}` and nginx to
      `${IOC_NGINX_IP:-172.28.0.10}`; the backend trusts `X-Forwarded-For`
      **only** from that one address. If the subnet collides with a host
      network, override both variables together. If another TLS proxy / load
      balancer sits in front of nginx, add its address to
      `IOC_WEB_TRUSTED_PROXIES` (deployment-specific). Never publish the
      backend port or trust networks untrusted clients can reach it from.
- [ ] Do not set uvicorn `--forwarded-allow-ips`/`FORWARDED_ALLOW_IPS`: client
      identity is resolved by the app's trusted-proxy policy.
- [ ] Batch budget: `IOC_WEB_BATCH_DEADLINE_SECONDS=25` keeps batch responses
      inside the browser (30 s) and nginx (60 s) timeouts. Raise all three
      together if you need longer batches.
- [ ] Redis has no password and is reachable only on `ioc-net` (no published
      port). If you move it off this private network, enable `requirepass`/TLS
      and put the credentials in `IOC_WEB_REDIS_URL` via the secret store.
- [ ] Provide provider API keys via the environment / secret manager, not the
      image.
