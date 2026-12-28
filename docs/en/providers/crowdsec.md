# CrowdSec Provider

## 1. Overview

`providers/crowdsec.py` asks
[CrowdSec CTI](https://docs.crowdsec.net/u/cti_api/intro) for the reputation
of an IP address: the attack behaviours the CrowdSec community saw, background
noise, and whether the address belongs to a known harmless service
(`false_positives`). It contributes up to 10 of the 100 score points.

---

## 2. Request and quota

| Endpoint | Use |
|---|---|
| `GET https://cti.api.crowdsec.net/v2/smoke/{ip}` | IPv4 and IPv6; key in the `x-api-key` header |

The free (Community) key has a quota of **120 requests a month**. One lookup
is therefore exactly one request: the HTTP layer does not retry it.

HTTP 429 is not taken for a per-minute limit but for "the monthly quota may be
used up". The provider result is `rate_limited`, and the missing answer is
`failed` with the reason `monthly_quota`: the row does not stay pending and
that result is not asked for again. Nothing is sent with the same key for one
hour; then a single request tests it. After the quota renews, look the IOC up
again without the cache to complete an old result.

Checking a stored key costs one request of the quota too.

---

## 3. Normalised data

| Field | Meaning | Check |
|---|---|---|
| `reputation` | `malicious`, `suspicious`, `known`, `safe`, `benign`, `unknown` | required |
| `confidence` | `low`, `medium`, `high`, `none` or null | evidence |
| `background_noise` | `low`, `medium`, `high`, `none` or null | evidence |
| `background_noise_score` | 0–10 or null | evidence |
| `scores_overall` | `aggressiveness`, `threat`, `trust`, `anomaly`, `total`: 0–5 or null | evidence |
| `behaviors`, `false_positives`, `classifications` | lists of `{name, label}`, at most 30 records | evidence |
| `first_seen`, `last_seen` | ISO 8601 text | context |
| `proxy_or_vpn` | boolean; null when CrowdSec does not send it | context |
| `as_name`, `as_num`, `country` | network name, AS number, two-letter country code | context |

An evidence field with an undocumented value makes the whole answer invalid. A
context field of the wrong type only becomes null.

The AI layer gets reputation, confidence, noise, scores, dates, AS number and
country as facts, and `as_name` and the names of the list records as quoted
text.

---

## 4. States

| Situation | Result |
|---|---|
| Valid answer | `success` |
| HTTP 404 — "CrowdSec has no record of this IP." | `not_found` (no evidence either way) |
| Unexpected value | `error` ("Invalid response from CrowdSec: …") |
| HTTP 403 | `error`; this is how CrowdSec refuses an invalid key, and the key check answers `invalid` |
| HTTP 429 | `rate_limited`, reason `monthly_quota` |
| Other 4xx / 5xx | `error` (`HTTP <code>`) |

---

## 5. Scoring

| Answer | Points |
|---|---|
| any `false_positives`, or `reputation` `safe` / `benign` | 0; no IP/domain floor, and a result that would have had one goes to human review |
| `reputation: malicious` | 10 |
| `reputation: suspicious` | 3 |
| otherwise | 0 |

The points are provisional; the accuracy regression will set the weight.
`false_positives` comes before the reputation: CrowdSec says an IP with such a
tag should not be considered malicious. `unknown` is no verdict.

A 10-point result also adds 0.20 to the detection confidence. `…:scan`
behaviours of an IP CrowdSec does not vouch for map to MITRE T1595 Active
Scanning (basis `observed`).

---

## 6. Caveats

- `known` is not "safe": CrowdSec knows the IP but gives no verdict.
- Trusted services (CDNs, cloud) can be abused; 0 points is context, not an
  allow-list.
- The CrowdSec documentation does not state IPv6 support or the answer for an
  unknown IP.

---

## 7. Related

- [Frontend contract (Turkish)](../../tr/providers/crowdsec-api-contract.md)
- [Provider Overview](overview.md)
- [Risk Scoring](../scoring/risk-scoring.md)
- [MITRE Mapping](../features/mitre-mapping.md)
- [Test: test_providers](../tests/test_providers.md)
