# test_aggregator_mitre

## 1. Purpose

`ioc_enricher/tests/test_aggregator_mitre.py` checks provider dispatch
(`core/aggregator.py`) and the MITRE ATT&CK mapping (`mitre/mapper.py`).
Deadline and worker-pool limits of the aggregator are in
`test_provider_limits.py` (`TestAggregatorLimits`). See
[Enrichment Engine](../features/enrichment-engine.md) and
[MITRE Mapping](../features/mitre-mapping.md).

---

## 2. Run

From the repository root, after the editable install:

```bash
python -m pytest ioc_enricher/tests/test_aggregator_mitre.py -v
python -m pytest ioc_enricher/tests/test_aggregator_mitre.py -k "MITRE" -v
python -m pytest ioc_enricher/tests/test_provider_limits.py -k "Aggregator" -v
```

---

## 3. What is covered (14 test functions)

| Class | Tests | Checks |
|---|---|---|
| `TestProviderAggregator` | `test_queries_all_eligible_providers`, `test_skips_ineligible_providers`, `test_returns_empty_dict_for_unknown_type`, `test_provider_exception_is_wrapped` | Only providers supporting the type are called; an unknown type returns no results; an exception raised by a provider becomes an `error` result for that provider |
| `TestMITREMapper` | `test_empty_results_returns_empty`, `test_malicious_vt_hash_maps_execution`, `test_malicious_vt_ip_without_c2_evidence_does_not_map_c2`, `test_vt_c2_category_ip_maps_c2`, `test_crowdsec_scan_behavior_maps_scanning`, `test_tor_ip_maps_proxy`, `test_shodan_vulns_maps_exploitation`, `test_email_phishing_maps_phishing`, `test_leaked_credentials_map_valid_accounts_under_an_attack_tactic`, `test_no_duplicate_technique_ids` | The mapping rules, generic reputation not mapped to C2, T1078 filed under Initial Access, de-duplication |

Providers are replaced by mocks; no network, no keys.

---

## 4. Related

- [Enrichment Engine](../features/enrichment-engine.md)
- [MITRE Mapping](../features/mitre-mapping.md)
- [Rate Limiter, Timeouts and Circuit Breaker](../features/rate-limiter.md)
