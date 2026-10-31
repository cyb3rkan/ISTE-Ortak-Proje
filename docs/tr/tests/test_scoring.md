# test_scoring

## 1. Amaç

`ioc_enricher/tests/test_scoring.py`, deterministik puanlayıcıyı denetler:
sağlayıcı katkıları, üst sınırlar, hash floor'ları, EICAR tanıma, tespit
güveni ve URL kalibrasyonu. Kanıt anlamı ve doğruluk senaryoları
`test_scoring_evidence.py`, `test_scoring_accuracy.py` ve `test_eicar.py`
içindedir. Bkz. [Risk Puanlama](../scoring/risk-scoring.md).

---

## 2. Çalıştırma

Depo kökünden, editable kurulumdan sonra:

```bash
python -m pytest ioc_enricher/tests/test_scoring.py -v
python -m pytest ioc_enricher/tests/test_scoring.py -k "HashModeFloor" -v
python -m pytest ioc_enricher/tests/test_scoring_evidence.py ioc_enricher/tests/test_scoring_accuracy.py -v
```

---

## 3. Kapsam

`test_scoring.py` (41 test fonksiyonu):

| Sınıf | Denetim |
|---|---|
| `TestRiskLevel` | Skor → seviye eşikleri |
| `TestRiskScorer` | Sağlayıcı başına puanlar ve üst sınırlar (VirusTotal 35, Tor bonuslu AbuseIPDB, OTX kademeleri, Shodan port/CVE, GreyNoise malicious/RIOT, ZeroBounce), başarısız sağlayıcılar 0 katar, toplam 100 ile sınırlı, gerekçeler mevcut |
| `TestHashModeFloor` | Güçlü / orta VirusTotal floor'ları, OTX desteği, tek zayıf sağlayıcıdan sıçrama yok, IP yolu etkilenmez |
| `TestEicarRecognition` | Bilinen EICAR hash'leri işaretlenir, alarmist gerekçe yok, yalnızca hash türleri |
| `TestDetectionConfidenceCalibration` | Zararsız IP düşük kalır, güçlü kanıt yüksek güven verir, seyrek sinyaller güveni şişirmez |
| `TestUrlScoringCalibration`, `TestUrlPhishingDownloadSignals`, `TestUrlBenignRegression` | URL biçimi sınırları, kategori ve VirusTotal ile yükseltme, zararsız hostlar, indirme/ikili içerik sinyalleri |

İlgili dosyalar:

| Dosya | Sınıflar | Denetim |
|---|---|---|
| `test_scoring_evidence.py` (30) | `TestUrlShapeAloneStaysLow`, `TestUrlhausFloorNeedsCorroboration`, `TestAllowlistKeepsProviderEvidence`, `TestProviderStatesStayDistinct`, `TestNoEvidenceIsNotClean`, `TestConflictingSourcesAreExplained`, `TestScoreConsistency` | Eksik kanıt asla temiz hüküm değildir; çelişen kaynaklar açıklanır |
| `test_scoring_accuracy.py` (29) | `TestCaseAGenericUrl`, `TestCaseBTorExit`, `TestEvidenceStatus`, `TestMitreEvidence`, `TestFallbackGuidance` | Uçtan uca doğruluk senaryoları |
| `test_eicar.py` (2) | `TestEicarRegistry` | Test dosyası kaydı |
| `tests/adapter/test_scoring_evidence_dto.py`, `test_scoring_explainability_dto.py` | — | Aynı alanların web DTO'sunda bulunması |

Sağlayıcı sonuçları bellekte oluşturulur (`ProviderResult` nesneleri); ağ ve
anahtar yoktur.

---

## 4. İlgili Belgeler

- [Risk Puanlama](../scoring/risk-scoring.md)
- [Sağlayıcı Genel Bakışı](../providers/overview.md)
