# IOC Enricher — Belgeleme

> Uzlaşma Göstergeleri için çok kaynaklı tehdit istihbaratı zenginleştirme

---

## Hızlı Gezinti

### Mimari
- [Sistem Genel Bakış](architecture/overview.md) — boru hattı aşamaları, bileşen haritası, eş zamanlılık modeli

### Özellikler
- [Zenginleştirme Motoru](features/enrichment-engine.md) — ana boru hattı yöneticisi
- [IOC Doğrulama](features/ioc-validation.md) — tür tespiti, defanging, format doğrulama
- [Önbellek Sistemi ve Rapor Saklama](features/cache-system.md) — dosya önbelleği, boyut sınırı, rapor saklama
- [Rate Limiter, Zaman Aşımları ve Circuit Breaker](features/rate-limiter.md) — sınırlı bekleme, HTTP 429, süre bütçeleri, yeniden denemeler
- [MITRE ATT&CK Eşleme](features/mitre-mapping.md) — sezgisel teknik eşleme
- [AI Analizi](features/ai-analysis.md) — isteğe bağlı Groq anlatı katmanı, gönderilen veri, yanıt doğrulama

### Risk Puanlama
- [Risk Puanlama Modeli](scoring/risk-scoring.md) — 0–100 deterministik puanlama, sağlayıcı ağırlıkları, eşikler
- [Doğruluk ölçümü](scoring/accuracy.md) — iki kör testin yöntemi, sonuçları ve sınırlamaları

### Sağlayıcılar
- [Sağlayıcı Genel Bakış](providers/overview.md) — yetenek matrisi, BaseProvider mimarisi
- [VirusTotal](providers/virustotal.md) — çok motorlu kötü amaçlı yazılım taraması (maks. 35 puan)
- [AbuseIPDB](providers/abuseipdb.md) — IP kötüye kullanım güven puanlama (maks. 25 puan)
- [Shodan](providers/shodan.md) — cihaz parmak izi + CVE'ler (maks. 10 puan)
- [AlienVault OTX](providers/otx.md) — tehdit istihbaratı darbeleri (maks. 15 puan)
- [CrowdSec](providers/crowdsec.md) — topluluk IP itibarı (maks. 10 puan)
- [ZeroBounce](providers/zerobounce.md) — e-posta doğrulama puanlaması (maks. 5 puan)

### Web
- [Hesap API sözleşmesi](security/accounts-api-contract.md) — kayıt, roller, kendi key'leri, kullanım, yapay zekâ yorumu, duyurular
- [CrowdSec API sözleşmesi](providers/crowdsec-api-contract.md) — arayüzün göreceği alanlar, eski GreyNoise raporları
- [Web API](../en/web/api.md) ve [Kimlik doğrulama](../en/web/authentication.md) (İngilizce)
- [Docker kurulumu](../../docker/README.md) (İngilizce)

### CLI
- [CLI Kullanımı](cli/usage.md) — komutlar, bayraklar, çıktı formatları, toplu işleme

### Güvenlik
- [Güvenlik Değerlendirmeleri](security/considerations.md) — tehdit modeli, sertleştirme kontrol listesi
- [Sır yönetimi](../SECRET_MANAGEMENT.md) (İngilizce)

### Testler
- [test_validator](tests/test_validator.md) — IOC tür tespiti ve doğrulama testleri
- [test_scoring](tests/test_scoring.md) — risk puanlama doğruluk testleri
- [test_cache](tests/test_cache.md) — önbellek TTL ve davranış testleri
- [test_providers](tests/test_providers.md) — sağlayıcı yanıt ayrıştırma testleri
- [test_aggregator_mitre](tests/test_aggregator_mitre.md) — toplama ve MITRE eşleme testleri

### Sorun giderme
- [Ağ bağlantı sorunları](troubleshooting/network.md) — proxy, TLS incelemesi, güvenlik duvarı

### Geliştirme
- [Test Rehberi](development/testing.md) — komutlar, test kategorileri
- [Katkı Rehberi](development/contributing.md) — kurulum, sağlayıcı ekleme, kod stili

---

## Risk Puanı Başvurusu

| Puan | Seviye | Eylem |
|---|---|---|
| 0–20 | `LOW` (düşük) | İzle veya yoksay |
| 21–50 | `MEDIUM` (orta) | Soruştur |
| 51–80 | `HIGH` (yüksek) | Önceliklendir ve tırmandır |
| 81–100 | `CRITICAL` (kritik) | Anında müdahale |

Varsayılan eşiklerdir; `SCORE_LOW_MAX`, `SCORE_MEDIUM_MAX` ve
`SCORE_HIGH_MAX` bunları değiştirir. Bir seviyeyi `evidence_status` ile
birlikte okuyun: `partial` veya `insufficient_data` kanıtlı bir `LOW`,
"yoksayılabilir" değil, "yeterli kanıt yok" demektir.

---

## Sağlayıcı Ağırlık Başvurusu

Ağırlıklar doğruluk regresyonundan sonra değişebilir; geçerli değerler koddadır
(`core/scoring.py`).

| Sağlayıcı | Maks. Puan | Birincil Sinyal |
|---|---|---|
| VirusTotal | 35 | Motor tespit oranı |
| AbuseIPDB | 25 | Kötüye kullanım güven puanı |
| OTX | 15 | Tehdit darbesi sayısı |
| Shodan | 10 | CVE'ler + yüksek riskli portlar |
| CrowdSec | 10 | Zararlı itibar |
| ZeroBounce | 5 | Toxic / spam tuzağı / kötüye kullanım sinyalleri |

---

*İngilizce belgeleme için bkz. [../en/README.md](../en/README.md)*
