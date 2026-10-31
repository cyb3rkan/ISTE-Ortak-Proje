# Zenginleştirme Motoru

## 1. Genel Bakış

`IOCEnricher` (`enricher.py`), CLI ve web API için zenginleştirme boru
hattını çalıştırır: girdiyi refang edip doğrular, önbelleğe bakar,
sağlayıcıları sorgular, deterministik olarak puanlar, MITRE ATT&CK'e eşler,
isteğe bağlı olarak bir AI anlatısı ekler, sonucu saklar ve isteğe bağlı
olarak rapor kaydeder.

Skor ve kanıt her zaman deterministiktir; AI katmanı yalnızca danışma
amaçlıdır ve bunları değiştiremez (bkz. [AI Analizi](ai-analysis.md)).

---

## 2. Bileşenler

```
IOCEnricher (enricher.py)
├── sanitize_ioc + IOCValidator  — refang ve doğrulama        (core/validator.py)
├── Cache                        — JSON dosya önbelleği        (utils/cache.py)
├── ProviderAggregator           — sınırlı worker havuzu, IOC başına süre bütçesi (core/aggregator.py)
│   └── sağlayıcılar             — yalnızca anahtarı yapılandırılmış olanlar
├── RiskScorer                   — 0–100 skor, kanıt durumu    (core/scoring.py)
├── MITREMapper                  — ATT&CK sezgileri            (mitre/mapper.py)
├── AIAnalyzer                   — isteğe bağlı Groq anlatısı  (core/analyzer.py)
└── ReportGenerator              — json / markdown / table / ndjson (reports/generator.py)
```

```python
IOCEnricher(config=Config, cache=None, ai_enabled=None)
```

`cache=None` yapılandırmadan bir `Cache` oluşturur; `ai_enabled=None`
`AI_PROVIDER` / `GROQ_API_KEY` değerlerine uyar. API anahtarı olmayan
sağlayıcılar oluşturulmaz, bu yüzden sonuçlarda hiç görünmezler.

---

## 3. `enrich()` boru hattı

```
enrich(raw_ioc, save_report=None, use_cache=True) -> EnrichmentResult

1. sanitize_ioc(raw_ioc)            "hxxps://malicious[.]example[.]com" -> "https://malicious.example.com"
2. IOCValidator.validate()          geçersiz girdi -> ValueError (hiçbir şey gönderilmez)
3. Cache.get(ioc.value)             isabet -> yeniden kurulan sonuç, from_cache=True (aşağıya bakın)
4. ProviderAggregator.query()       uygun tüm sağlayıcılar; aynı anda en fazla
                                    MAX_CONCURRENT_REQUESTS, IOC_DEADLINE_SECONDS ile sınırlı
5. RiskScorer.score()               skor, seviye, gerekçeler, evidence_status, kapsam
6. MITREMapper.map()                ATT&CK teknikleri
7. AIAnalyzer.analyse()             yalnızca AI katmanı açıkken; herhangi bir hata ->
                                    deterministik analiz
8. Cache.set(ioc.value, result)     use_cache true ise
9. ReportGenerator.save()           save_report "json" veya "markdown" ise
```

**Önbellek isabeti:** saklanan sağlayıcı sonuçları kullanılır — sağlayıcılar
yeniden sorgulanmaz — ve skor, MITRE eşlemesi ve deterministik anlatı
bunlardan yeniden hesaplanır; gerçek bir AI anlatısı yeni AI çağrısı
yapılmadan korunur. Okunamayan bir kayıt atılır ve yeni bir zenginleştirme
çalışır. Önbellek anahtarı yalnızca IOC değeridir: kayıt yazıldıktan sonra
yapılandırılan bir sağlayıcı, kaydın süresi dolunca veya `use_cache=False`
(`--no-cache`) ile görünür.

---

## 4. Python API

```python
from ioc_enricher import IOCEnricher

enricher = IOCEnricher()

result = enricher.enrich("203.0.113.7")
result.risk_score.score            # 0-100
result.risk_score.level.value      # "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
result.risk_score.evidence_status  # "complete" | "partial" | "insufficient_data"
result.provider_results            # {sağlayıcı adı: ProviderResult}
result.from_cache                  # önbellekten geldiyse True
result.to_dict()                   # metadata, risk_assessment, threat_intelligence,
                                   # mitre_attack, ai_analysis

enricher.enrich("203.0.113.7", use_cache=False)     # sağlayıcıları her zaman sorgula
enricher.enrich("203.0.113.7", save_report="json")  # ayrıca rapor dosyası yaz

results = enricher.enrich_batch(["203.0.113.7", "not-an-ioc"])
# [EnrichmentResult, ValueError] — her girdi için sırayla bir öğe, ardışık işlenir
```

Hiç sağlayıcı anahtarı yoksa sonuçta sağlayıcı verisi olmaz; skor 0, seviye
`LOW` ve `evidence_status` `insufficient_data` olur: bu "zararsız" değil,
"kanıt yok" demektir.

---

## 5. Hata yönetimi

| Durum | Davranış |
|---|---|
| Geçersiz veya desteklenmeyen IOC | `enrich()` `ValueError` fırlatır; `enrich_batch()` istisnayı listeye koyar |
| Sağlayıcı hatası, zaman aşımı, hız sınırı, açık devre | O sağlayıcının sonucuna yazılır; diğer sağlayıcılar devam eder — bkz. [Rate Limiter](rate-limiter.md) |
| Yapılandırılmış / uygun sağlayıcı yok | Boş sağlayıcı sonuçları, `insufficient_data` |
| AI kapalı | `ai_analysis` `None` olur |
| AI çağrısı başarısız veya yanıt reddedildi | Audit kaydıyla deterministik analiz; skor değişmez |
| Okunamayan önbellek kaydı | Atılır; yeni zenginleştirme |
| Önbelleğe yazma başarısız | Logda uyarı; sonuç yine de döner |

---

## 6. Süreler

Depoda bir benchmark kaydı yoktur; bu yüzden bu sayfa tipik gecikmeleri değil,
üst sınırları verir:

- bir IOC'nin sağlayıcı aşaması `IOC_DEADLINE_SECONDS` içinde biter
  (varsayılan 60; `0` sınırı kapatır);
- AI çağrısı açıksa `GROQ_TIMEOUT_SECONDS` ile sınırlıdır (varsayılan 30);
- `enrich_batch()` ve CLI `--file` IOC'leri art arda işler; web batch uç
  noktası `IOC_WEB_BATCH_DEADLINE_SECONDS` sonunda durur;
- önbellek isabeti hiçbir sağlayıcı isteği göndermez.

---

## 7. En iyi uygulamalar

- Zamana duyarlı olaylarda `from_cache` değerine bakın; sağlayıcı verisinin
  güncel olması gerekiyorsa `--no-cache` ile yeniden çalıştırın.
- Seviyeyi okumadan önce `evidence_status` ve `unavailable_providers`
  değerlerini okuyun: `partial` veya `insufficient_data` kanıtlı bir `LOW`
  temiz bir hüküm değildir.
- Karar için AI anlatısını değil, deterministik gerekçeleri temel alın.

---

## 8. İlgili Belgeler

- [Önbellek Sistemi ve Rapor Saklama](cache-system.md)
- [Rate Limiter, Zaman Aşımları ve Circuit Breaker](rate-limiter.md)
- [AI Analizi](ai-analysis.md)
- [Risk Puanlama](../scoring/risk-scoring.md)
- [Mimari Genel Bakış](../architecture/overview.md)
