# Testing and CI

## Continuous integration

[`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) runs on every push/PR:
backend tests, frontend unit tests + build, Playwright E2E (mocked API),
Playwright E2E against the real FastAPI app with a fake enricher, Docker image
builds with a `docker compose config` check, and a security job: frontend
secret/XSS-sink grep, a **blocking** `pip-audit --strict` over the hashed
locks, a **blocking** `npm audit --audit-level=low`, report-only CycloneDX
SBOMs, a pattern-based secret scan of tracked configuration files and
Bandit (fails on findings of at least medium severity and medium confidence). CI uses no repository secrets and makes no provider or AI calls.
Whether a given commit passed CI is not recorded in this repository.

## Running the tests

The recommended setup installs the hash-pinned test lock and the package
(editable), after which the suites import `ioc_enricher` through the normal
mechanism:

```bash
python -m pip install -r requirements.txt   # = requirements/test.txt (runtime + redis + test)
python -m pip install --no-deps -e .
python -m pytest tests ioc_enricher/tests -q                         # everything
python -m pytest ioc_enricher/tests -q                               # core engine
python -m pytest tests/adapter tests/cli tests/api tests/security -q # web/adapter

# What CI runs (coverage gate 80 %):
python -m pytest ioc_enricher/tests tests/adapter tests/cli tests/api tests/security \
  --cov=ioc_enricher --cov-report=term-missing --cov-fail-under=80 -q
```

> Both test trees can be collected in one invocation (`pyproject.toml` sets
> `--import-mode=importlib`).
>
> `tests/conftest.py` keeps a tiny `sys.path` fallback for a *fresh* checkout
> (before the editable install). It applies to `pytest` and `python -m
> pytest` alike whenever the run includes the `tests/` tree — every command
> above except the core-engine one: the outer `ioc_enricher/` directory that
> `python -m pytest` finds through the current directory is recognised as a
> namespace package, not the package. Without the install, run
> `ioc_enricher/tests` alone with plain `pytest` or set
> `PYTHONPATH=ioc_enricher`.
>
> The suites never read a `.env` (`IOC_ENRICHER_DOTENV=0`) and keep the app
> log on the console (`LOG_FILE` empty), so a test run appends nothing to
> `logs/`.

> **Runtime artifacts.** `logs/`, `reports/` and `data/` (with their
> `ioc_enricher/` counterparts) are runtime directories and are ignored
> entirely by `.gitignore`, `.gitkeep` files included. If a previous commit
> tracked any of them, untrack with e.g.
> `git rm -r --cached logs reports data`.

## Frontend tests

The frontend has its own scripts:

```bash
cd frontend
npm ci
npm run test             # Vitest unit tests
npm run build            # type check + production build
npm run e2e:install      # once: Playwright's Chromium
npm run e2e              # Playwright, mocked API
npm run e2e:integration  # Playwright against the real FastAPI app (fake enricher)
```

No test needs a provider or AI key. This page does not record the result of
any particular run.
