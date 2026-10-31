# Enrichment Engine

## 1. Overview

`IOCEnricher` (`enricher.py`) runs the enrichment pipeline for the CLI and the
web API: refang and validate the input, look up the cache, query the
providers, score deterministically, map to MITRE ATT&CK, optionally add an AI
narrative, store the result and optionally save a report.

The score and the evidence are always deterministic; the AI layer is
advisory and cannot change them (see [AI Analysis](ai-analysis.md)).

---

## 2. Components

```
IOCEnricher (enricher.py)
├── sanitize_ioc + IOCValidator  — refang and validate   (core/validator.py)
├── Cache                        — JSON file cache        (utils/cache.py)
├── ProviderAggregator           — bounded worker pool, per-IOC deadline (core/aggregator.py)
│   └── providers                — only those with a configured key
├── RiskScorer                   — 0–100 score, evidence status (core/scoring.py)
├── MITREMapper                  — ATT&CK heuristics       (mitre/mapper.py)
├── AIAnalyzer                   — optional Groq narrative (core/analyzer.py)
└── ReportGenerator              — json / markdown / table / ndjson (reports/generator.py)
```

```python
IOCEnricher(config=Config, cache=None, ai_enabled=None)
```

`cache=None` builds a `Cache` from the configuration; `ai_enabled=None`
follows `AI_PROVIDER` / `GROQ_API_KEY`. Providers without an API key are not
created, so they never appear in results.

---

## 3. Pipeline of `enrich()`

```
enrich(raw_ioc, save_report=None, use_cache=True) -> EnrichmentResult

1. sanitize_ioc(raw_ioc)            "hxxps://malicious[.]example[.]com" -> "https://malicious.example.com"
2. IOCValidator.validate()          invalid input -> ValueError (nothing is sent)
3. Cache.get(ioc.value)             hit -> rebuilt result, from_cache=True (see below)
4. ProviderAggregator.query()       all eligible providers, at most MAX_CONCURRENT_REQUESTS
                                    at once, bounded by IOC_DEADLINE_SECONDS
5. RiskScorer.score()               score, level, reasons, evidence_status, coverage
6. MITREMapper.map()                ATT&CK techniques
7. AIAnalyzer.analyse()             only when the AI layer is enabled; any error ->
                                    deterministic analysis
8. Cache.set(ioc.value, result)     when use_cache is true
9. ReportGenerator.save()           when save_report is "json" or "markdown"
```

**Cache hit:** the stored provider results are used — providers are not
queried again — and the score, MITRE mapping and a deterministic narrative
are recomputed from them; a real AI narrative is kept without a new AI call.
An entry that cannot be read is dropped and a fresh enrichment runs. The
cache key is the IOC value only: a provider configured after an entry was
written appears once the entry expires or with `use_cache=False`
(`--no-cache`).

---

## 4. Python API

```python
from ioc_enricher import IOCEnricher

enricher = IOCEnricher()

result = enricher.enrich("203.0.113.7")
result.risk_score.score            # 0-100
result.risk_score.level.value      # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
result.risk_score.evidence_status  # "complete" | "partial" | "insufficient_data"
result.provider_results            # {provider name: ProviderResult}
result.from_cache                  # True when served from the cache
result.to_dict()                   # metadata, risk_assessment, threat_intelligence,
                                   # mitre_attack, ai_analysis

enricher.enrich("203.0.113.7", use_cache=False)     # always query the providers
enricher.enrich("203.0.113.7", save_report="json")  # also write a report file

results = enricher.enrich_batch(["203.0.113.7", "not-an-ioc"])
# [EnrichmentResult, ValueError] — one entry per input, in order, processed sequentially
```

Without any provider key the result has no provider data, score 0, level
`LOW` and `evidence_status` `insufficient_data`: "no evidence", not "benign".

---

## 5. Error handling

| Situation | Behaviour |
|---|---|
| Invalid or unsupported IOC | `enrich()` raises `ValueError`; `enrich_batch()` puts the exception in the list |
| Provider error, timeout, rate limit, open circuit | Recorded in that provider's result; the other providers continue — see [Rate Limiter](rate-limiter.md) |
| No provider configured / none eligible | Empty provider results, `insufficient_data` |
| AI disabled | `ai_analysis` is `None` |
| AI call fails or the reply is rejected | Deterministic analysis with an audit trail; the score is unchanged |
| Unreadable cache entry | Dropped; fresh enrichment |
| Cache write fails | Warning in the log; the result is still returned |

---

## 6. Timing

The repository records no benchmark, so this page gives bounds, not typical
latencies:

- the provider phase of one IOC ends within `IOC_DEADLINE_SECONDS` (default
  60; `0` disables the bound);
- the AI call, when enabled, is bounded by `GROQ_TIMEOUT_SECONDS` (default
  30);
- `enrich_batch()` and CLI `--file` process IOCs one after another; the web
  batch endpoint stops after `IOC_WEB_BATCH_DEADLINE_SECONDS`;
- a cache hit sends no provider request.

---

## 7. Best practices

- Check `from_cache` for time-sensitive incidents; re-run with `--no-cache`
  if the provider data must be current.
- Read `evidence_status` and `unavailable_providers` before reading the
  level: a `LOW` with `partial` or `insufficient_data` evidence is not a
  clean verdict.
- Use the deterministic reasons, not the AI narrative, as the basis for a
  decision.

---

## 8. Related

- [Cache System and Report Retention](cache-system.md)
- [Rate Limiter, Timeouts and Circuit Breaker](rate-limiter.md)
- [AI Analysis](ai-analysis.md)
- [Risk Scoring](../scoring/risk-scoring.md)
- [Architecture Overview](../architecture/overview.md)
