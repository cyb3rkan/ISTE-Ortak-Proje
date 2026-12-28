# test_aggregator_mitre

## 1. Amaç

`ioc_enricher/tests/test_aggregator_mitre.py`, sağlayıcı dağıtımını
(`core/aggregator.py`) ve MITRE ATT&CK eşlemesini (`mitre/mapper.py`)
denetler. Aggregator'ın süre bütçesi ve worker havuzu sınırları
`test_provider_limits.py` (`TestAggregatorLimits`) içindedir. Bkz.
[Zenginleştirme Motoru](../features/enrichment-engine.md) ve
[MITRE Eşleme](../features/mitre-mapping.md).

---

## 2. Çalıştırma

Depo kökünden, editable kurulumdan sonra:

```bash
python -m pytest ioc_enricher/tests/test_aggregator_mitre.py -v
python -m pytest ioc_enricher/tests/test_aggregator_mitre.py -k "MITRE" -v
python -m pytest ioc_enricher/tests/test_provider_limits.py -k "Aggregator" -v
```

---

## 3. Kapsam (14 test fonksiyonu)

| Sınıf | Testler | Denetim |
|---|---|---|
| `TestProviderAggregator` | `test_queries_all_eligible_providers`, `test_skips_ineligible_providers`, `test_returns_empty_dict_for_unknown_type`, `test_provider_exception_is_wrapped` | Yalnızca türü destekleyen sağlayıcılar çağrılır; bilinmeyen tür sonuç döndürmez; bir sağlayıcının fırlattığı istisna o sağlayıcı için `error` sonucuna dönüşür |
| `TestMITREMapper` | `test_empty_results_returns_empty`, `test_malicious_vt_hash_maps_execution`, `test_malicious_vt_ip_without_c2_evidence_does_not_map_c2`, `test_vt_c2_category_ip_maps_c2`, `test_crowdsec_scan_behavior_maps_scanning`, `test_tor_ip_maps_proxy`, `test_shodan_vulns_maps_exploitation`, `test_email_phishing_maps_phishing`, `test_leaked_credentials_map_valid_accounts_under_an_attack_tactic`, `test_no_duplicate_technique_ids` | Eşleme kuralları, genel itibarın C2'ye eşlenmemesi, T1078'in Initial Access altında olması, tekilleştirme |

Sağlayıcılar mock'larla değiştirilir; ağ ve anahtar yoktur.

---

## 4. İlgili Belgeler

- [Zenginleştirme Motoru](../features/enrichment-engine.md)
- [MITRE Eşleme](../features/mitre-mapping.md)
- [Rate Limiter, Zaman Aşımları ve Circuit Breaker](../features/rate-limiter.md)
