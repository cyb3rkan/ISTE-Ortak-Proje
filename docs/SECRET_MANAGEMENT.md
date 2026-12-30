# Secret Management

This public repository does not store runtime secrets.

- Never commit `.env` files. Use `.env.example` as the configuration template;
  it leaves every secret empty (`tests/security/test_example_config.py`).
- Keep provider API keys, the Groq key, JWT signing secrets, web API keys and
  admin password hashes in local environment files or deployment-platform
  secret stores.
- Only public browser configuration may use `VITE_` variables. Provider keys
  and authentication secrets must remain server-side.
- Obtain API keys from each provider dashboard and supply them at deploy time.
- If a secret may have been exposed, revoke or rotate it immediately and
  assess repository history before publishing.

## Secrets and how to rotate them

The repository records no completed rotation; the open items of the past
exposure are listed in [`SECURITY.md`](../SECURITY.md). Record a rotation there
(setting names and dates only, never values) once it is done and confirmed.

| Secret | Where it is set | Rotation | Effect |
|--------|-----------------|----------|--------|
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `OTX_API_KEY`, `CROWDSEC_CTI_KEY`, `ZEROBOUNCE_API_KEY` | Environment / root `.env` (Docker: `env_file: ../.env`) | Revoke the old key in the provider's dashboard, create a new one, update the environment, restart the CLI shell or recreate the backend container | Only new requests use the new key; a revoked key answers HTTP 401 and the provider is skipped for 300 s |
| `GROQ_API_KEY` | Same | Same, in the Groq console | AI narratives resume with the new key; without a valid key enrichment falls back to the deterministic analysis |
| `IOC_WEB_JWT_SECRET_KEY` | Environment / root `.env` | Generate a new value with `python -c "import secrets; print(secrets.token_hex(32))"`, replace the old line (do not append a second one), recreate the backend | Every issued access and refresh token becomes invalid: all users sign in again |
| `IOC_WEB_API_KEYS`, `IOC_WEB_ADMIN_API_KEYS` | Environment / root `.env` | Comma-separated lists: generate the new key (`python -c "import secrets; print(secrets.token_urlsafe(32))"`), add it, move every caller to it, then remove the old key | Requests with a removed (invalid) or ignored (placeholder / weak) key get 403; requests without a key get 401 |
| `IOC_WEB_BOOTSTRAP_ADMIN_PASSWORD_HASH` | Environment / root `.env` | Create a new hash with `python -m ioc_enricher.web.api.security.password` (prompts, prints only the hash), replace it, recreate the backend | New logins need the new password, and every access and refresh token issued for the old hash is refused (401): all sessions end once the backend runs with the new hash. A new `IOC_WEB_BOOTSTRAP_ADMIN_USERNAME` has the same effect |
| `IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET` | Environment / root `.env` | `python -m ioc_enricher.web.api.security.totp`, replace it, restart the backend, add it to the authenticator app again | Codes from the old secret stop working |
| `IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY` | Environment / root `.env` | Only after an exposure: generate a new one (command in `.env.example`) and restart | Stored provider keys and two-factor secrets become unreadable: users enter their keys again and two-factor must be set up again |
| `IOC_WEB_ACCESS_LOG_IP_KEY` (optional) | Environment / root `.env` | Generate with `python -c "import secrets; print(secrets.token_hex(32))"`, replace it, recreate the backend | Client pseudonyms in the access log change, so lines from before and after cannot be correlated. Unset: a random key per process |
| `IOC_WEB_REDIS_URL` credentials (if Redis requires them) | Environment | Change them in Redis and in the environment together | Until both match, refresh answers 503 (fail closed) and rate limits fall back to per-process counters |

Generate secrets; never hand-pick them or reuse values from documentation. The
backend refuses placeholder JWT secrets and web API keys in every mode and
weak ones in debug and (by default) in production
(`IOC_WEB_REQUIRE_STRONG_JWT_SECRET_IN_PROD`,
`IOC_WEB_REQUIRE_STRONG_API_KEYS_IN_PROD`).

## After an exposure

1. Revoke or rotate the exposed secret first (table above) — rewriting Git
   history does not undo an exposure that already happened.
2. Confirm the revocation at the provider and note it in `SECURITY.md`
   without the value.
3. Review where the value may have been copied: logs, CI output, shell
   history, screenshots, issue trackers, AI-tool transcripts.
4. Enable the hosting platform's secret scanning / push protection if
   available.
