# Risk Scoring

## 1. Overview

`core/scoring.py` (`RiskScorer.score(provider_results, ioc_value=None,
ioc_type=None)`) turns provider data into a deterministic 0–100 score, a
level, human-readable reasons and an explicit statement of how much evidence
there was. The AI layer never changes any of it.

Tests: `ioc_enricher/tests/test_scoring.py`, `test_scoring_accuracy.py`,
`test_scoring_evidence.py`, `test_eicar.py`, and the DTO tests in
`tests/adapter/test_scoring_*`.

---

## 2. Provider contributions

Only a provider result with status `success` adds points; `not_found`,
`error`, `timeout` and `rate_limited` add nothing.

| Provider | Max | Rule (`int()` truncates) |
|---|---|---|
| VirusTotal | 35 | `int(malicious / total_engines × 35)` + `min(5, int(suspicious / total_engines × 10))`, capped at 35; `total_engines` counts only engines with a verdict |
| AbuseIPDB | 25 | `int(abuse_confidence_score × 0.25)`, +5 for a Tor exit node, capped at 25 |
| AlienVault OTX | 15 | pulses 0 → 0, 1–2 → 5, 3–5 → 9, 6–10 → 12, more → 15 |
| Shodan | 10 | high-risk ports (21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 11211, 27017): `min(5, 2 × count)` + CVEs: `min(5, 2 × count)`, capped at 10 |
| CrowdSec | 10 | `safe` / `benign` or any `false_positives` tag → 0 with a reason; `malicious` → 10; `suspicious` → 3; otherwise 0 (provisional weights) |
| ZeroBounce | 5 | toxic +3, spam trap +2, abuse +1, disposable +1, email domain younger than 30 days +1, capped at 5; invalid / catch-all / unknown / role-based score 0 |

The sum is the provider envelope (`breakdown`). VirusTotal answers without a
detection add an explanatory reason (reason texts are Turkish): "engine
sonucu yok — verdict yok …" (no verdict, not a clean result) or "0/N engine
malicious olarak işaretledi — şu provider'larla çelişiyor: …".

---

## 3. Calibration

Calibration can only raise the score; every step is listed in
`score_adjustments` and `applied_floors`, and `calibration_note` explains a
final score above the provider envelope.

**Hash IOCs (MD5/SHA1/SHA256)** — first matching floor:

| VirusTotal evidence | Score floor |
|---|---|
| ratio ≥ 0.80 and ≥ 20 engines | 85 |
| ratio ≥ 0.50 and ≥ 10 malicious | 75 |
| ratio ≥ 0.20 and ≥ 5 malicious | 55 |
| ≥ 10 malicious, whatever the ratio | 55 |
| strong VirusTotal (first row) + OTX ≥ 10 / ≥ 25 pulses | 85 / 90 |

**IP and domain IOCs** — by the number of VirusTotal engines that say
malicious (`network_vt_floor`); no floor applies when the score is already
higher:

| Evidence | Score floor |
|---|---|
| 5–9 engines | 35 (`MEDIUM`) |
| domain only: 5–9 engines and OTX ≥ 5 pulses | 60 (`HIGH`) |
| ≥ 10 engines | 60 (`HIGH`) |
| ≥ 10 engines and AbuseIPDB ≥ 90% | 70 (`HIGH`) |
| domain only: ≥ 10 engines and OTX ≥ 10 pulses | 85 (`CRITICAL`) |
| ≥ 20 engines and (AbuseIPDB ≥ 90% or OTX ≥ 10 pulses) | 85 (`CRITICAL`) |

The highest matching row applies. The domain rows leave IPs out on purpose:
clean addresses such as public DNS servers collect many OTX pulses too.

Exceptions: an IP with AbuseIPDB `is_tor` gets no floor and keeps its
provider score. When CrowdSec (`safe`, `benign` or a `false_positives` tag)
or the AbuseIPDB whitelist vouches for the IP, no floor applies either; with 5 or more malicious engines the result
gets `risk.requires_human_review: true` and a reason naming the conflict.

Known internet scanners: when AbuseIPDB's `domain` field is `censys.com`,
`shadowserver.org`, `modat.io` or a subdomain of one of them, no floor
applies, the provider points stay as they are, the result gets
`risk.requires_human_review: true` and a reason names the floor that was not
applied. Only `domain` counts; reverse DNS (`hostnames`), the ISP text and
OTX tags do not. Without an AbuseIPDB answer there is no exception. The list
has one place in the code: `KNOWN_SCANNER_DOMAINS` in `core/scoring.py`.

**Known test files** (EICAR family, `core/eicar.py`) keep their score but get
an operational note ("safe by design … indicates working detection"),
`is_known_test_file: true`, detection confidence ≥ 0.95 and no human-review
requirement.

**URL IOCs** — URL shape (IP host, non-standard port, suspicious path or
extension, plain HTTP) adds at most 20 points; the only shape-only floor is
the triad IP host + non-standard port + executable extension → 45. Higher URL
floors need provider evidence (VirusTotal detections or a malicious
category). A benign-host allow-list switches off the shape rules only.

VirusTotal detections alone set these URL floors — first match:

| VirusTotal evidence | Score floor |
|---|---|
| ≥ 20 malicious | 70 (`HIGH`) |
| ≥ 10 malicious, or ratio ≥ 0.20 with ≥ 40 engines | 60 (`HIGH`) |
| ≥ 8 malicious and ratio ≥ 0.10 | 45 (`MEDIUM`) |

---

## 4. Levels

| Score | Level |
|---|---|
| 0–20 | `LOW` |
| 21–50 | `MEDIUM` |
| 51–80 | `HIGH` |
| 81–100 | `CRITICAL` |

`SCORE_LOW_MAX` (20), `SCORE_MEDIUM_MAX` (50) and `SCORE_HIGH_MAX` (80)
change the thresholds.

---

## 5. Evidence status

| Field | Meaning |
|---|---|
| `provider_coverage.queried` | Providers that returned a result other than `unsupported` |
| `provider_coverage.responded` | `success` with something to judge (VirusTotal needs at least one engine verdict, CrowdSec a reputation other than `unknown`) |
| `provider_coverage.not_found` | Answered, but had no record / no analysis |
| `provider_coverage.failed` | `error`, `timeout` or `rate_limited`; also listed in `unavailable_providers` |
| `evidence_status` | `insufficient_data` when nothing responded with evidence, or for a `LOW` hash or URL VirusTotal has no verdict on; otherwise `partial` when any provider failed; otherwise `complete` |
| `verdict` | What to show: `UNKNOWN` for `insufficient_data`, otherwise `level` |
| `review_cause` | Why `risk.requires_human_review` is set: `conflict` (CrowdSec or the AbuseIPDB whitelist vouches for the IP) or `scanner` (known internet scanner); `conflict` when both apply |
| `no_known_threat` | `true` only for a `LOW` score with a VirusTotal verdict, no malicious or suspicious engine and no adverse signal from AbuseIPDB (confidence > 0% or Tor) or CrowdSec (`malicious` or `suspicious`); only then does the UI say that no threat is known |

For a hash or URL that VirusTotal has no record of, or that no engine has
judged, OTX pulses alone are not evidence: a
pulse is a mention, not a malicious verdict.

Read the level together with `evidence_status`: a `LOW` with `partial` or
`insufficient_data` evidence means "not enough evidence", not "clean". The
web UI, the reports and the CLI show this explicitly, with `UNKNOWN` in place
of the level for `insufficient_data` (see [CLI Usage](../cli/usage.md)).

---

## 6. Confidence and strength

- `detection_confidence` (0–0.95) weighs the quality of the evidence:
  VirusTotal ratio tiers, OTX pulse tiers, AbuseIPDB confidence tiers, a
  CrowdSec `malicious` reputation, and for URLs strong VirusTotal
  counts, categories and (not on benign hosts) URL shape. Many answering
  providers with weak signals still give a low value.
- `evidence_strength` is `none`, `weak`, `moderate`, `strong` or
  `very_strong`.
- Human review (`ai_analysis.requires_human_review`) is required for
  `insufficient_data`, for `risk.requires_human_review`, and for scores in the ambiguous band
  `HUMAN_REVIEW_MIN`–`HUMAN_REVIEW_MAX` (35–65) unless the evidence is
  `strong`/`very_strong` or the IOC is a known test file. The AI may add a
  review flag but never clear one.

---

## 7. Worked example (illustrative values)

Hash IOC; VirusTotal 60 malicious of 70 engines with a verdict, 2 suspicious;
OTX 12 pulses; no other provider configured:

```
VirusTotal   int(60/70 × 35) = 30, suspicious bonus int(2/70 × 10) = 0  → 30
OTX          12 pulses                                               → 15
Envelope                                                               45
Hash floor   ratio 0.86 ≥ 0.80 and 70 ≥ 20 engines → 85; OTX ≥ 10    → 85
Final        85 → CRITICAL, evidence_status complete
```

---

## 8. Limitations

- Weights and floors are fixed heuristics in code, not a calibrated
  statistical model; they are not configurable except for the level and
  review thresholds.
- Provider data can be wrong, outdated or manipulated; a high score is a
  triage signal, not proof.
- Real threats that only a few engines (1–4) flag can stay `LOW`. In the
  December 2026 check, 172.86.88.188 and 144.172.112.50, published by Talos as
  BeaverTail infrastructure (3 engines each), scored 13.
- Shared-hosting IPs can show as `MEDIUM` because of reports about other sites
  on them: GitHub Pages 185.199.111.153 (28) and Netlify 75.2.60.5 (23). These
  points come from AbuseIPDB and OTX, not from the floors.
- Providers that failed are excluded from the score instead of being
  retried later; check `unavailable_providers`.
- A cache hit recomputes the score from cached provider data, which can be
  up to `CACHE_TTL_HOURS` old.

---

## 9. Related

- [Enrichment Engine](../features/enrichment-engine.md)
- [Provider Overview](../providers/overview.md)
- [AI Analysis](../features/ai-analysis.md)
- [Test: test_scoring](../tests/test_scoring.md)
