# Güvenlik Değerlendirmeleri

## 1. Genel Bakış

Bu sayfa kodda uygulanan güvenlik kontrollerini, sınırlarını ve operatöre
kalan işleri anlatır. Bir uyumluluk beyanı değildir: depoda yasal uyumluluk
(GDPR/KVKK veya benzeri), sağlayıcıların veri saklaması, sağlayıcı kotaları
veya belirli bir üretim kurulumunun güvenliği hakkında kanıt yoktur.

Güvenlik açığı bildirimi ve web API'nin kimlik doğrulama modeli kök dizindeki
[`SECURITY.md`](../../../SECURITY.md) dosyasında anlatılır.

---

## 2. Varlıklar ve tehditler

| Varlık | Nerede |
|---|---|
| Sağlayıcı ve Groq API anahtarları, JWT sırrı, web API anahtarları, yönetici parola hash'i | Ortam değişkenleri veya geliştirme amaçlı `.env` dosyası |
| İncelenen IOC'ler | Bellek, önbellek dosyaları, rapor dosyaları, sağlayıcı ve AI istekleri |
| Sağlayıcı sonuçları | Bellek, önbellek dosyaları, rapor dosyaları |
| Raporlar | `<REPORTS_DIR>/` (CLI) ve `<REPORTS_DIR>/web/` (web API) |
| Loglar | `LOG_FILE` (varsayılan `logs/ioc_enricher.log`, çalışma dizinine göre; boş değer dosyayı kapatır) ve stderr |

| Tehdit | Vektör |
|---|---|
| Anahtar hırsızlığı | `.env` veya logların açığa çıkması, kabuk geçmişi, ekran görüntüleri |
| Düşmanca IOC veya sağlayıcı içeriği | Kontrol/bidi karakterleri, işaretleme, aşırı uzun değerler, AI katmanına prompt injection |
| Soruşturmanın açığa çıkması | Üçüncü taraf sağlayıcılara ve AI sağlayıcısına gönderilen IOC'ler |
| Yerel kurcalama | Önbellek veya rapor dizinlerine yazma erişimi |

---

## 3. Sırlar

### Saklama

- Anahtarlar ortamdan veya yalnızca geçerli dizindeki `.env` dosyasından
  okunur (`IOC_ENRICHER_DOTENV=<yol>` bir dosya seçer,
  `IOC_ENRICHER_DOTENV=0` yüklemeyi kapatır). Ortamda zaten olan değerler
  önceliklidir. Anahtarlar hiçbir zaman CLI argümanı değildir.
- `.env` ve `.env.*` (`.env.example` dışında) `.gitignore` içindedir. Dosyayı
  kısıtlayın: `chmod 600 .env` (Linux/macOS).
- `.env.example` tüm sırları boş bırakır; `tests/security/test_example_config.py`
  bunu denetler ve `README.md` ile `docker/README.md` içinde düz metin JWT
  sırrı bulunmamasını sağlar.

### Sağlayıcılara iletim

| Sağlayıcı | Anahtar nasıl gönderilir |
|---|---|
| VirusTotal | `x-apikey` başlığı |
| AbuseIPDB | `Key` başlığı |
| AlienVault OTX | `X-OTX-API-KEY` başlığı |
| CrowdSec | `x-api-key` başlığı |
| ZeroBounce | `api_key` POST form alanı (URL'de asla yer almaz) |
| Shodan | `key` **URL query parametresi** (Shodan API bunu gerektirir) |
| Groq | `Authorization: Bearer` başlığı |

Uygulama logu URL query string'lerini maskelediği için Shodan anahtarı
uygulama loguna düşmez; ancak istek URL'sinin parçasıdır ve yol üzerindeki
TLS'i açan bir proxy onu görebilir.

### Rotasyon

Depoda herhangi bir anahtarın rotasyonunun yapıldığına dair kayıt yoktur. Bir
anahtar açığa çıkmış olabilirse (commit'lenmiş, loglanmış, ekran görüntüsünde
veya transcript'te paylaşılmış): sağlayıcıda iptal edin, yenisini oluşturun,
ortamı veya sır deposunu güncelleyin ve servisleri yeniden başlatın.
`IOC_WEB_JWT_SECRET_KEY`, bootstrap yönetici parola hash'i veya kullanıcı
adı değiştirilince verilmiş tüm access ve refresh token'ları geçersiz olur;
tüm kullanıcılar yeniden oturum açar. Bkz.
[`docs/SECRET_MANAGEMENT.md`](../../SECRET_MANAGEMENT.md).

---

## 4. Log hijyeni

`ioc_enricher` logger'ının her kaydı, hangi handler yazarsa yazsın,
oluşturulurken temizlenir (`utils/logger.py`):

| Kalıp | Loga yazılan |
|---|---|
| api_key, apikey, x-apikey, groq/openai api key, token, access/refresh token, secret, password, passwd, authorization, key için `<ad>=<değer>` / `<ad>: <değer>` — değer uzunluğu fark etmez | `<ad>=***REDACTED***` |
| `Bearer …` / `Basic …` kimlik bilgileri | `<şema>=***REDACTED***` |
| JWT biçimli dizgiler (`eyJ….….…`) | `<token>` |
| E-posta adresleri | `<email>` |
| URL kimlik bilgisi / query string / fragment | `https://<redacted>@host`, `?<redacted>`, silinir |
| İstisnalar | Temizlenmiş traceback |

IOC'ler `ipv4#cc383ad6a3dc` gibi anahtarlı bir parmak iziyle loglanır (süreç
başına rastgele anahtarla HMAC): aynı IOC tek bir çalıştırma içinde
ilişkilendirilebilir, yeniden başlatmalar arasında ilişkilendirilemez ve
parmak izi olası IOC'lerden oluşan bir sözlükle geri çözülemez.

Sınırlar:

- Maskeleme kalıp tabanlıdır: bu biçimlerden biri olmadan yazılan bir sır
  (örneğin serbest metin içinde çıplak bir anahtar) tanınmaz.
- `ioc_enricher` ad alanı dışında yalnızca iki kaynak yeniden yazılır:
  `urllib3` / `requests` kayıtları aynı maskelemeden geçer ve istek yolları
  `/<redacted>` ile değiştirilir (urllib3'ün yeniden deneme uyarısı IOC'yi ve
  Shodan'ın `key=` değerini içeren sağlayıcı yolunu yazar); uvicorn'un
  erişim satırı erişim logu kurallarından geçer (istemci anahtarlı takma
  adla, rapor kimlikleri ilk 8 onaltılık haneyle, sır biçimli sorgu
  değerleri maskeli). Diğer kütüphanelerin kayıtları işlenmez.
- Web erişim loglarındaki istemci IP'leri anahtarlı HMAC takma adlarıdır:
  `IOC_WEB_ACCESS_LOG_IP_KEY` ile yeniden başlatmalar arasında sabit, aksi
  hâlde süreç başınadır.
- Log dizini yoksa yalnızca sahibine açık oluşturulur (`0700`, POSIX); log
  dosyasının kendisi sürecin umask değerini alır.
- Renk kodları yalnızca etkileşimli bir terminale yazılır; `NO_COLOR`
  bunları kapatır.

Web API'nin döndürdüğü hata mesajları ayrı bir temizleyiciden geçer
(`web/mappers.py`); bu temizleyici `gsk_…`, `sk-…`, `gh*_…` ve `AKIA…` gibi
anahtar biçimlerini ve sır adlarından sonra gelen her uzunluktaki değeri de
maskeler.

---

## 5. Girdi doğrulama

`IOCValidator` her sağlayıcı çağrısından önce çalışır: yalnızca tanınan
türler (IPv4/IPv6, alan adı, URL, MD5/SHA1/SHA256, e-posta), en fazla 2048
karakter (alan adları 253), defang gösterimi sabit kalıplarla geri çevrilir
(`eval` yok, kabuk yok).

Kontrol, biçim (U+202E gibi bidi override'lar, sıfır genişlikli, BOM),
surrogate veya satır/paragraf ayırıcı karakter içeren IOC'ler reddedilir;
hata mesajı değeri yansıtmaz. URL içindeki olağan Unicode geçerli kalır.
Defang gösterimi harf büyüklüğünden bağımsız tanınır (`hXXp://`, `[DOT]`).
Sağlayıcı ve AI metni çıktıda yine etkisizleştirilir (bölüm 6) ve AI istemi
IOC'yi JSON kodlanmış olarak taşır.

---

## 6. Çıktı güvenliği

- **CLI:** terminal, tablo ve Markdown çıktısı ESC, BEL, CR, C1 kontrolleri,
  bidi override'ları ve sıfır genişlikli karakterleri `\x1b` gibi görünür
  kaçış dizileri olarak gösterir; JSON çıktısı bunları kaçırır, böylece
  çözülen değerler değişmez. Markdown raporları sağlayıcı ve AI
  metninden ters tırnak ve `<>` karakterlerini de çıkarır, metni tek satıra
  indirir, bağlantı, resim, tablo ve vurgu karakterlerini kaçırır ve URL'leri
  tıklanamaz yazar (`hxxps://`). Bkz. [CLI Kullanımı](../cli/usage.md).
- **Web arayüzü:** React tüm metni escape eder; `dangerouslySetInnerHTML`
  kullanılmaz ve Markdown raporlar düz metin olarak gösterilir.
  `revealInvisible` (`frontend/src/lib/safeRender.ts`) görünmez karakterleri
  `[U+202E]` gibi işaretlerle gösterir; kopyalanan ve indirilen değerler ham
  kalır.
- **AI çıktısı** alan alan doğrulanır ve skoru ya da kanıtı asla değiştirmez;
  bkz. [AI Analizi](../features/ai-analysis.md).

---

## 7. Diskteki veriler

| Veri | Kontrol | Operatörün işi |
|---|---|---|
| Önbellek (`Config.CACHE_DIR`, kaynak kodda `ioc_enricher/data/cache/`) | SHA-256 dosya adları, yalnızca sahibine açık dizin ve dosyalar (POSIX), şema denetimleri, TTL ve boyut sınırı | Dizini özel tutun; çalışma kopyasını paylaşmadan önce temizleyin |
| Web raporları | UUID adlar, yalnızca sahibine açık dosyalar (POSIX), `REPORT_RETENTION_DAYS` / `REPORT_MAX_TOTAL_MB` saklama kuralı | — |
| CLI raporları | Adda IOC yok, üzerine yazılmaz, yalnızca sahibine açık (POSIX) | **Otomatik budanmaz** — kendiniz silin |
| Loglar | Maskeleme (bölüm 4), `LOG_MAX_BYTES` × `LOG_BACKUP_COUNT` rotasyonu | Log dizinini kısıtlayın; logları yalnızca güvenilir sistemlere gönderin |

Ayrıntılar: [Önbellek Sistemi ve Rapor Saklama](../features/cache-system.md).
`data/`, `reports/`, `logs/`, `*.log` ve bunların `ioc_enricher/` altındaki
karşılıkları `.gitignore` içindedir.

---

## 8. Ağ

- Sağlayıcı istekleri sabit HTTPS uç noktalarına gider; HTTPS olmayan bir URL
  hiçbir şey gönderilmeden `error` sonucuyla reddedilir. TLS sertifika
  doğrulaması her zaman açıktır (`verify=True`). Groq temel URL'si de HTTPS
  olmalıdır.
- `requests`, ortamdaki `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`
  değişkenlerine uyar.
- Yeniden denemeler, zaman aşımları ve circuit breaker
  [Rate Limiter, Zaman Aşımları ve Circuit Breaker](../features/rate-limiter.md)
  belgesinde anlatılır.

---

## 9. Üçüncü taraflara veri aktarımı

Yapılandırılmış her sağlayıcı IOC değerini (veya ondan türetilen URL kimliği
gibi bir tanımlayıcıyı) alır. Yapılandırılmamış sağlayıcılar çağrılmaz. AI
katmanı açıkken Groq, IOC değerini ve türetilmiş olguları alır; bkz.
[AI Analizi § Groq'a gönderilen veriler](../features/ai-analysis.md).
Zenginleştirme verisini AI sağlayıcısından uzak tutmak için
`AI_PROVIDER=disabled` ayarlayın.

Bir sağlayıcıyı sorgulamak, soruşturmaya duyulan ilgiyi o sağlayıcıya ve
sorgu verisini gözlemleyebilen herkese açığa çıkarabilir. Soruşturma verisi
göndermeden önce her sağlayıcının koşullarını ve kurumunuzun veri işleme
kurallarını inceleyin; bu proje sağlayıcıların bu veriyi nasıl sakladığı veya
kullandığı hakkında bir beyanda bulunmaz.

---

## 10. Web API kontrolleri

| Kontrol | Varsayılan | Notlar |
|---|---|---|
| Kimlik doğrulama | Kapalı | Ne API anahtarları (`IOC_WEB_AUTH_ENABLED`) ne kullanıcı girişi (`IOC_WEB_USER_AUTH_ENABLED`) yapılandırılmışsa korumalı rotalar 503, yönetici rotaları 403 döner. |
| Kimlik doğrulamasız geliştirme modu | Kapalı | `IOC_WEB_DEV_ALLOW_UNAUTHENTICATED=true`, `IOC_WEB_DEBUG=true` gerektirir; yönetici rotalarını asla açmaz. |
| JWT sırrı | — | Eksik veya yer tutucu sırlar her zaman reddedilir; zayıf sırlar debug'da ve `IOC_WEB_REQUIRE_STRONG_JWT_SECRET_IN_PROD=false` değilse üretimde reddedilir. |
| Web API anahtarları | — | Yer tutucular her zaman yok sayılır; zayıf anahtarlar debug'da ve `IOC_WEB_REQUIRE_STRONG_API_KEYS_IN_PROD=false` değilse üretimde yok sayılır (bilinmeyen anahtar gibi 403). |
| Kullanıcı oturumları | — | Token'lar hesabın kullanıcı adı ve parola hash'inin parmak izini taşır: yeni bir hash, kullanıcı adı veya JWT sırrı tüm oturumları sonlandırır. |
| API belgeleri | Yalnızca debug | `IOC_WEB_ENABLE_DOCS` geçersiz kılar; `IOC_WEB_ALLOW_DOCS_WITHOUT_AUTH=false` belgeleri tamamen kapatır. |
| CORS | 5173 ve 3000 portlarında `localhost`/`127.0.0.1` | `*` atılır. |
| Hız sınırları | Dakikada 30 enrich, 5 batch, 1 önbellek temizleme, 10 login, 30 refresh | Bellekte veya `IOC_WEB_REDIS_URL` ile paylaşımlı. |
| İstek gövdesi | 256 KiB | `IOC_WEB_MAX_BODY_BYTES`. |
| Proxy başlıkları | Yok sayılır | `IOC_WEB_TRUST_PROXY_HEADERS` + `IOC_WEB_TRUSTED_PROXIES`. |
| HSTS / güvenli refresh çerezi | Kapalı | HTTPS arkasında `IOC_WEB_HSTS_ENABLED` ve `IOC_WEB_REFRESH_COOKIE_SECURE` açın. |

Tam başvuru: [Web API](../../en/web/api.md), [Kimlik doğrulama](../../en/web/authentication.md) (İngilizce) ve
[`SECURITY.md`](../../../SECURITY.md).

---

## 11. Sağlayıcıya güven

Sağlayıcı yanıtları tipli `ProviderResult.data` alanlarına ayrıştırılır;
beklenmeyen anahtarlar puanlamaya ulaşmaz. Yine de sonuç sağlayıcı verisi
kadar iyidir — bu veri yanlış, eski veya topluluk gönderimleri yoluyla
manipüle edilmiş olabilir. `not_found` "temiz" değil, "kanıt yok" demektir.
Yalnızca IOC Enricher çıktısına dayanarak engelleme veya izolasyon kararı
vermeyin.

---

## 12. Sıkılaştırma kontrol listesi

```
[ ] .env chmod 600, asla commit'lenmez; üretimde sır deposu veya ortam kullanılır
[ ] Açığa çıkmış veya paylaşılmış anahtarlar sağlayıcıda iptal edilip yenilendi
[ ] Web API: kimlik doğrulama açık, üretilmiş JWT sırrı ve API anahtarları, üretimde belgeler kapalı
[ ] HTTPS arkasında: IOC_WEB_HSTS_ENABLED=true, IOC_WEB_REFRESH_COOKIE_SECURE=true
[ ] Proxy başlıklarına yalnızca listelenen proxy'ler için güveniliyor
[ ] Önbellek, rapor ve log dizinleri servis hesabına özel (root değil)
[ ] CLI raporları temizleniyor; web rapor saklama süresi politikanıza uygun
[ ] Veri işleme kuralları IOC'lerin Groq'a gönderilmesini yasaklıyorsa AI katmanı kapalı
[ ] Geliştirme ve üretim için ayrı anahtarlar; sağlayıcı kullanımı izleniyor
[ ] TLS doğrulaması açık; gerekiyorsa kurumsal proxy yapılandırılmış
```

---

## 13. İlgili Belgeler

- [AI Analizi](../features/ai-analysis.md)
- [Önbellek Sistemi ve Rapor Saklama](../features/cache-system.md)
- [Rate Limiter, Zaman Aşımları ve Circuit Breaker](../features/rate-limiter.md)
- [CLI Kullanımı](../cli/usage.md)
- [Sağlayıcı Genel Bakışı](../providers/overview.md)
