# Mimari Genel Bakış

## 1. Genel Bakış

IOC Enricher; IPv4/IPv6 adreslerini, alan adlarını, URL'leri, MD5/SHA1/SHA256
hash'lerini ve e-posta adreslerini en fazla altı tehdit istihbaratı
sağlayıcısıyla (VirusTotal, AbuseIPDB, Shodan, AlienVault OTX, CrowdSec,
ZeroBounce) zenginleştirir, açık bir kanıt durumuyla deterministik 0–100 risk
skoru hesaplar, sinyalleri MITRE ATT&CK'e eşler ve isteğe bağlı bir AI
anlatısı (Groq) ekleyebilir.

Tek bir çekirdek boru hattını paylaşan üç giriş noktası vardır:

- **CLI** (`python -m ioc_enricher`);
- **Python API** (`IOCEnricher`);
- nginx tarafından sunulan bir **React arayüzüyle** birlikte **web API**
  (FastAPI, `/api/v1`).

Kodda görülen tasarım kuralları:

- skor ve kanıt deterministiktir; AI katmanı bunları değiştiremez;
- başarısız, yavaş veya hız sınırına takılan bir sağlayıcı kendi sonucunda
  raporlanır ve zenginleştirme devam eder;
- eksik kanıt olduğu gibi raporlanır (`partial`, `insufficient_data`,
  `not_found`), asla "temiz" olarak değil;
- web katmanında güvenli varsayılanlar (kimlik doğrulama yapılandırılmamışsa
  korumalı rotalar çalışmayı reddeder).

---

## 2. Üst düzey görünüm

```
 Tarayıcı ── nginx (frontend imajı, :8080) ──/api/──► FastAPI backend (:8000)
                                                          │
 CLI (cli/main.py) ─────────────┐                         ▼
 Python API ────────────────────┼────────────►  EnrichmentService (web/service.py)
                                ▼                         │
                        IOCEnricher (enricher.py) ◄───────┘
                                │
   sanitize_ioc + IOCValidator ─┤
   Cache (isabet → yeniden kurulan sonuç)
   ProviderAggregator ──────────┼──► VirusTotal · AbuseIPDB · Shodan
     (worker havuzu, süre)      │    AlienVault OTX · CrowdSec · ZeroBounce
   RiskScorer ──────────────────┤
   MITREMapper ─────────────────┤
   AIAnalyzer (isteğe bağlı) ───┼──► Groq (HTTPS)
   Cache.set / ReportGenerator ─┘
```

Docker (`docker/docker-compose.yml`): `frontend` (nginx, host portu 3000 →
8080), `backend` (8000 portunda FastAPI, yalnızca compose ağından
erişilebilir) ve `redis` (paylaşımlı hız sınırları ve refresh token iptali,
kalıcılık yok).

---

## 3. Bileşenler

| Bileşen | Modül | Sorumluluk |
|---|---|---|
| `IOCEnricher` | `enricher.py` | Boru hattı yöneticisi, Python API |
| `sanitize_ioc`, `IOCValidator` | `core/validator.py` | Refang, tür tespiti, doğrulama |
| `ProviderAggregator` | `core/aggregator.py` | Sınırlı worker havuzu, IOC başına süre bütçesi |
| `BaseProvider` + sağlayıcılar | `providers/` | HTTPS istekleri, hız sınırı, yeniden deneme, circuit breaker, ayrıştırma |
| `RateLimiter` | `utils/rate_limiter.py` | Sağlayıcı key'i başına token bucket'lar (key'in özetiyle), süreç içinde paylaşılır |
| `RiskScorer` | `core/scoring.py` | Deterministik skor, gerekçeler, kanıt durumu, kapsam |
| `MITREMapper` | `mitre/mapper.py` | Sinyalden tekniğe sezgisel eşleme |
| `AIAnalyzer` | `core/analyzer.py` | İsteğe bağlı Groq anlatısı, yanıt doğrulama, deterministik yedek |
| `Cache` | `utils/cache.py` | TTL, şema sürümü ve boyut sınırı olan JSON dosya önbelleği |
| `ReportGenerator` | `reports/generator.py` | Terminal, tablo, Markdown, JSON, NDJSON çıktı ve rapor dosyaları |
| `Config` | `utils/config.py` | Ortam yapılandırması, `.env` yükleme |
| Logger | `utils/logger.py` | IOC parmak izli, maskelenmiş, dönen loglar |
| `create_app` | `web/api/app.py` | FastAPI uygulaması, ayar doğrulama, middleware, router'lar |
| `EnrichmentService` | `web/service.py` | Web'den `IOCEnricher` çağrıları, batch bütçesi, rapor kaydetme |
| DTO'lar ve mapper'lar | `web/schemas.py`, `web/mappers.py` | Yanıt sözleşmesi (`extra="forbid"`), hata temizleme |
| `ReportStore` | `web/report_store.py` | Web raporları: UUID adlar, saklama süresi |
| Güvenlik | `web/api/security/` | API anahtarları, JWT, CSRF, parola hash'leme, politikalar |

---

## 4. Boru hattı

```
ham dizgi ─► sanitize_ioc ─► IOCValidator ─► Cache.get ──isabet──► yeniden kurulan sonuç
                                                │ ıska
                                                ▼
                        ProviderAggregator.query (yalnızca uygun sağlayıcılar)
                                                ▼
                        RiskScorer.score ─► MITREMapper.map ─► AIAnalyzer (isteğe bağlı)
                                                ▼
                        EnrichmentResult ─► Cache.set ─► rapor (isteğe bağlı)
```

Adım adım ayrıntılar, önbellek isabeti davranışı ve Python API:
[Zenginleştirme Motoru](../features/enrichment-engine.md).

---

## 5. Eşzamanlılık ve süre sınırları

- Her `IOCEnricher`, `MAX_CONCURRENT_REQUESTS` (varsayılan 24) iş
  parçacıklı bir worker havuzuna sahip tek bir `ProviderAggregator` taşır;
  havuz o örneğin tüm zenginleştirmelerince paylaşılır. CLI ve web servisi
  birer enricher kullanır.
- Her IOC'nin bir sağlayıcı aşaması süresi vardır, `IOC_DEADLINE_SECONDS`
  (varsayılan 60): yanıt vermeyen sağlayıcılar `timeout` olur, kuyruktaki
  çağrılar iptal edilir ve yürüyen bir çağrının beklemeleri ile HTTP zaman
  aşımları bu süreye göre kısaltılır.
- Hız sınırlama sağlayıcı key'i başınadır (bir kullanıcının kotası veya 429'u
  başkasını etkilemez) ve süreç içinde paylaşılır; beklemeler
  `RATE_LIMIT_MAX_WAIT_SECONDS` ve süre bütçesiyle sınırlıdır; HTTP 429
  çağıranı uyutmadan yalnızca o key'i duraklatır.
- CLI `--file` ve `enrich_batch()` IOC'leri art arda işler. Web batch aynı anda
  en fazla `IOC_WEB_BATCH_CONCURRENCY` (varsayılan 3) IOC çalıştırır ve
  `IOC_WEB_BATCH_DEADLINE_SECONDS` sonrasında yeni IOC başlatmaz.

Ayrıntılar: [Rate Limiter, Zaman Aşımları ve Circuit Breaker](../features/rate-limiter.md).

---

## 6. Sağlayıcı sözleşmesi

```
BaseProvider (providers/base.py)
├── SUPPORTED_IOC_TYPES: frozenset[IOCType]   — sağlayıcının yanıtladığı türler
├── supports(ioc_type) -> bool                — aggregator tarafından kullanılır
├── _get_headers() -> dict                    — kimlik doğrulama başlıkları
├── _request(method, url, params=…, json_body=…) -> ProviderResult
│       yalnızca HTTPS, hız sınırı, süre bütçesi, yeniden deneme, circuit breaker, JSON denetimi
└── lookup_ip / lookup_domain / lookup_url / lookup_hash / lookup_email (value: str)
        varsayılan: `unsupported` sonucu
```

Aggregator, IOC türüne karşılık gelen yöntemi (IPv4 ve IPv6 için
`lookup_ip`, MD5/SHA1/SHA256 için `lookup_hash`), `SUPPORTED_IOC_TYPES`
kümesi bu türü içeren her yapılandırılmış sağlayıcıda çağırır.

---

## 7. Web katmanı

Middleware, en dıştan başlayarak: istek gövdesi sınırı → istek kimliği →
güvenlik başlıkları → istek loglama → hız sınırlama (açıksa) → CORS → GZip.
`/api/v1` altındaki router'lar: `health`, `auth` (giriş, kayıt), `me` (hesap,
iki aşamalı doğrulama, kendi key'leri, kullanım), `enrich`, `providers`,
`cache`, `reports` (yapay zekâ yorumu dahil), `announcement` ve `admin`. Yanıtlar bilinmeyen alanları reddeden DTO'lardan
oluşturulur; hatalar API'den çıkmadan önce temizlenir. Yapılandırma, kimlik
doğrulama ve uç nokta listesi [Web API](../../en/web/api.md),
[Kimlik doğrulama](../../en/web/authentication.md) (İngilizce) ve [`SECURITY.md`](../../../SECURITY.md) dosyalarında anlatılır.

---

## 8. Hata yönetimi

| Hata | Davranış |
|---|---|
| Sağlayıcı HTTP 500/502/503/504 veya bağlantı hatası | Üstel beklemeyle en fazla 2 yeniden deneme (okuma zaman aşımı yeniden denenmez), ardından `error` / `timeout` |
| Sağlayıcı HTTP 429 | Sağlayıcı duraklatılır (`Retry-After`, 1–3600 sn, varsayılan 60); sonuç `rate_limited` |
| Bekleme bütçesi içinde hız slotu yok | İstek gönderilmez; `rate_limited` |
| Sağlayıcı zaman aşımı veya IOC süresi içinde yanıt yok | `timeout` |
| Tekrarlanan geçici hatalar | 5 hatadan sonra devre açılır; 60 sn sonra half-open deneme |
| Sağlayıcı anahtarı reddeder (HTTP 401) | `error`; sağlayıcı 300 sn boyunca yeniden çağrılmaz |
| Tüm sağlayıcılar erişilemez | Kanıtsız skor; `insufficient_data` |
| Geçersiz IOC | Herhangi bir sağlayıcı çağrısından önce `ValueError` (web API: doğrulama hatası) |
| Okunamayan önbellek kaydı | Atılır; yeni zenginleştirme |
| AI hatası veya reddedilen yanıt | Audit kaydıyla deterministik analiz |

---

## 9. Performans

Depoda benchmark sonucu yoktur; bu yüzden burada tipik gecikme verilmez. Üst
sınırlar bölüm 5'teki süreler, AI zaman aşımı (`GROQ_TIMEOUT_SECONDS`,
varsayılan 30) ve sağlayıcı hız ayarlarıdır (örneğin VirusTotal genel API'si
için dakikada 4 istek).

---

## 10. İlgili Belgeler

- [Zenginleştirme Motoru](../features/enrichment-engine.md)
- [IOC Doğrulama](../features/ioc-validation.md)
- [Risk Puanlama](../scoring/risk-scoring.md)
- [MITRE Eşleme](../features/mitre-mapping.md)
- [Önbellek Sistemi ve Rapor Saklama](../features/cache-system.md)
- [Rate Limiter, Zaman Aşımları ve Circuit Breaker](../features/rate-limiter.md)
- [AI Analizi](../features/ai-analysis.md)
- [Sağlayıcı Genel Bakışı](../providers/overview.md)
- [Güvenlik Değerlendirmeleri](../security/considerations.md)
