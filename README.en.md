# IOC Enricher

[Türkçe (full README)](README.md)

IOC Enricher checks a suspicious IP address, domain, URL, file hash or e-mail
address (an *indicator of compromise*) against six threat-intelligence sources
at once, combines the answers into one 0–100 risk score and shows why. Sources
that did not answer are named: missing data is never presented as "clean".

Built as a university group project.

## Highlights

- **Explainable, rule-based score** with each source's contribution, the reasons
  and the state of the evidence.
- **Single and batch analysis** (up to 50 IOCs), with IOC extraction from pasted
  text and logs.
- **Bring your own keys**: web users analyse only with their own provider keys,
  stored encrypted; usage bars show what is left where the quota is known.
- **AI comment on request** (Groq): written from the saved report, never changes
  the score.
- **Roles**: user, SOC analyst, manager and system administrator, with
  announcements, an audit log and two-factor sign-in.
- **CLI and Python API** besides the web app.

**Stack:** Python, FastAPI, Pydantic v2, SQLite, optional Redis · React,
TypeScript, Vite, Tailwind CSS · Docker Compose, GitHub Actions, pytest, Vitest,
Playwright.

**Providers:** VirusTotal, AbuseIPDB, Shodan, AlienVault OTX, CrowdSec,
ZeroBounce. Free quotas are listed in the
[Turkish README](README.md#providerlar-ve-ücretsiz-kotaları).

## Try the CLI

```bash
git clone https://github.com/cyb3rkan/ISTE-Ortak-Proje.git
cd ISTE-Ortak-Proje
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python -m pip install --no-deps -e .
cp .env.example .env             # add the provider keys you have (last section)
python -m ioc_enricher --ioc 203.0.113.7
```

## Run the web app

Accounts are verified by an e-mailed code, so an SMTP server is required. For a
local trial, use the [Mailpit](https://github.com/axllent/mailpit) test inbox:

1. `docker run -d --name ioc-mailpit -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025 axllent/mailpit`
2. In `.env`, generate `IOC_WEB_JWT_SECRET_KEY` and
   `IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY` with the commands written above them, and
   set `IOC_WEB_REGISTRATION_ENABLED=true`, `IOC_WEB_SMTP_PORT=1025`,
   `IOC_WEB_SMTP_SECURITY=none`, `IOC_WEB_SMTP_FROM=no-reply@ioc-enricher.test` and
   `IOC_WEB_SMTP_HOST` (see the next step).
3. Start it one of two ways:
   - **Docker Desktop:** `IOC_WEB_SMTP_HOST=host.docker.internal`, then
     `docker compose --env-file .env -f docker/docker-compose.yml up -d --build`
     and open <http://localhost:3000>.
   - **Without Docker for the app:** `IOC_WEB_SMTP_HOST=127.0.0.1` and an empty
     `IOC_WEB_REDIS_URL`; run `uvicorn ioc_enricher.web.api.app:app`, then in
     `frontend/` run `cp .env.example .env.local`, `npm ci`, `npm run dev` and open
     <http://127.0.0.1:5173>.
4. Register, read the code at <http://127.0.0.1:8025>, sign in, add a provider key
   on **API Key'lerim** and analyse an IOC. The interface is in Turkish.

## Limits

- Results are only as good as the provider data; do not block on the score alone.
  The source weights may change after the accuracy regression
  ([method and limits](docs/en/scoring/accuracy.md)).
- IOCs are sent to the queried providers and, when a comment is requested, to Groq.
- Accounts live in one SQLite file: one server, no OAuth / OIDC, no server-side
  analysis history.

## More

[Documentation](docs/en/README.md) · [Web API](docs/en/web/api.md) ·
[Docker](docker/README.md) · [Security policy](SECURITY.md) ·
[Contributing](docs/en/development/contributing.md)

[MIT License](LICENSE). For education and authorised security work only.
