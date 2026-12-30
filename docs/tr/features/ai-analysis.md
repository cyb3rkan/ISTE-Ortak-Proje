# Yapay Zeka Analizi

## 1. Genel Bakış

AI katmanı (`core/analyzer.py`, `AIAnalyzer` sınıfı), deterministik sonucun
üzerine eklenen isteğe bağlı bir anlatıdır. **Groq**'un OpenAI uyumlu
chat-completions HTTP API'sini doğrudan çağırır (üretici SDK'sı yoktur).
OpenAI veya başka bir backend yoktur.

Anlatı skoru, seviyeyi veya kanıtı hiçbir zaman değiştirmez: bunlar AI
çağrılmadan önce deterministik puanlayıcı tarafından hesaplanır ve model
yanıtı beklenen şemaya uymuyorsa bütünüyle reddedilir.
`ioc_enricher/tests/test_ai_output_validation.py`
(`test_reply_cannot_change_score_or_evidence`,
`test_rejected_reply_never_reaches_the_result`) iki kuralı da sabitler.

---

## 2. AI katmanı ne zaman çalışır

Giriş noktasına göre değişir:

- **Web** (`/enrich`, `/enrich/batch`): Groq **kendiliğinden çağrılmaz**. Sonuç
  kural tabanlı özeti taşır (`source: "deterministic"`). Giriş yapmış `user`
  veya `analyst` "Yapay zekâ yorumu al" düğmesine basabilir;
  `POST /reports/{id}/ai-comment` isteği kayıtlı rapordan tek bir yorum yazar,
  sağlayıcıları yeniden sorgulamaz ve skoru değiştirmez. Kullanıcı ve sunucu
  başına günlük sınır vardır (varsayılan 10 ve 40); sistem yöneticisi özelliği
  kapatabilir. `X-API-Key` istemcileri yorum isteyemez. Sözleşme:
  [Yapay zekâ yorumu](../security/accounts-api-contract.md#yapay-zekâ-yorumu).
- **CLI ve Python API**: katman açıksa `enrich()` sırasında aşağıdaki tabloya
  göre kendiliğinden çalışır.

`GROQ_API_KEY` sunucu genelinde tek anahtardır; kullanıcılar Groq anahtarı girmez.

| Durum (CLI / Python API) | Sonuçta ne var | `ai_analysis` | `source` |
|---|---|---|---|
| AI kapalı (Groq anahtarı yok veya `AI_PROVIDER=disabled`) | Hiç anlatı yok | `null` | — |
| AI açık, geçerli model yanıtı | Model anlatısı | nesne | `"ai"` |
| AI açık, kullanılabilir sağlayıcı verisi yok (`evidence_status = insufficient_data`) | Deterministik analiz; **Groq çağrısı yapılmaz** | nesne | `"deterministic"` |
| AI açık, çağrı başarısız (zaman aşımı, ağ, 2xx dışı, bozuk gövde) | Deterministik analiz; `audit_trail` denenen çağrıyı kaydeder | nesne | `"deterministic"` |
| AI açık, yanıt doğrulamada reddedildi | Deterministik analiz; reddedilen metin asla gösterilmez veya loglanmaz | nesne | `"deterministic"` |

`source` yalnızca kökenini kaydetmeyen saklı sonuçlarda `null` olur (mapper
asla tahmin etmez). Zenginleştirme AI katmanı yüzünden hiçbir zaman başarısız
olmaz.

---

## 3. Groq'a (üçüncü taraf) gönderilen veri

Web'de istenen her yapay zekâ yorumu ve katman açıkken kullanılabilir
sağlayıcı verisi olan her CLI / Python zenginleştirmesi `GROQ_BASE_URL`
adresine bir istek gönderir (yalnızca HTTPS; düz HTTP
reddedilir). İstem şunları içerir:

- **IOC değerinin kendisi** ve türü — en fazla 256 karakter; "ignore
  previous" veya "system prompt" gibi ifadeler `[FILTERED]` ile değiştirilir
  ve değer JSON kodlanmış olarak yerleştirilir (kontrol ve ASCII dışı
  karakterler JSON kaçış dizisi olarak görünür); bunun dışında e-posta adresi
  veya iç hostname IOC'si olduğu gibi gönderilir;
- deterministik skor, seviye, tespit güveni, skor gerekçeleri ve bir kanıt
  özeti (kapsam, yanıt vermeyen sağlayıcılar, floor'lar, URL sinyalleri);
- sağlayıcı başına allowlist'teki alanlar (`_AI_PROVIDER_FIELDS`), örneğin
  VirusTotal sayıları ve kategorileri, AbuseIPDB güven skoru ve Tor bayrağı,
  Shodan portları ve CVE kimlikleri;
- kısa sağlayıcı metinleri (sayfa başlıkları, ISP/organizasyon adları, OTX
  pulse adları) **güvenilmeyen metin olarak alıntılanır**: temizlenir, her
  biri en fazla 120 karakterdir ve istemde talimat değil veri olarak
  işaretlenir.

`REDACT_BEFORE_AI=true` (varsayılan) iken adı `REDACT_FIELDS` içinde geçen
sağlayıcı alanları gönderilmeden önce `[REDACTED]` ile değiştirilir. Bundan
bağımsız olarak metin alanları 64 karaktere, liste/sözlük alanları 10 öğeye
kısaltılır (`core/analyzer.py` içindeki sabitler). Maskeleme IOC değerine
**uygulanmaz**.

Gönderilmeyenler: API anahtarları, ham sağlayıcı yanıtları, abuse raporu
yorumları, servis banner'ları. VirusTotal'ın `no_result_engines` alanı ve
AbuseIPDB'nin `categories` alanı da şu an AI görünümünde yer almaz.

Soruşturma verisini üçüncü tarafla paylaşamayan kuruluşlar katmanı kapalı
tutmalıdır (`AI_PROVIDER=disabled`).

---

## 4. Yapılandırma

| Değişken | Varsayılan | Anlamı |
|---|---|---|
| `AI_PROVIDER` | ayarsız | `groq` veya `disabled`. Ayarsız (veya eski bir `openai` dahil başka herhangi bir değer): `GROQ_API_KEY` varsa Groq açılır. |
| `GROQ_API_KEY` | boş | Groq anahtarı. Boş = AI kapalı. Asla loglanmaz veya döndürülmez. |
| `GROQ_BASE_URL` | `https://api.groq.com/openai/v1` | HTTPS olmalıdır. |
| `GROQ_MODEL` | `openai/gpt-oss-20b` | Model adı (`audit_trail.model` içinde kaydedilir). |
| `GROQ_MAX_TOKENS` | `3000` | Yanıt bütçesi. Sınırda kesilen yanıt reddedilir ve logda belirtilir. Groq giriş ve yanıtı dakikalık token sınırına birlikte sayabilir; istek sınırdan büyükse HTTP 413 döner. |
| `GROQ_TEMPERATURE` | `0.2` | Örnekleme sıcaklığı. |
| `GROQ_TIMEOUT_SECONDS` | `30` | Çağrının okuma zaman aşımı (bağlantı zaman aşımı 10 sn). |
| `REDACT_BEFORE_AI` | `true` | `REDACT_FIELDS` içindeki alanları maskeler. |
| `REDACT_FIELDS` | `email,token,api_key,apikey,groq_api_key,authorization,bearer,internal_ip,hostname,username,path` | Maskelenecek alan adları. |
| `HUMAN_REVIEW_MIN` / `HUMAN_REVIEW_MAX` | `35` / `65` | Deterministik insan incelemesi kuralının skor aralığı. |

Yukarıdaki alan başına uzunluk sınırları sabittir ve bir ayarı yoktur;
eski bir `.env` dosyasında kalan `REDACT_MAX_FIELD_LEN` etkisizdir.

```bash
# .env (sahte değer)
AI_PROVIDER=groq
GROQ_API_KEY=gsk_FAKE_EXAMPLE_KEY
```

### Groq'u açmak

1. [console.groq.com/keys](https://console.groq.com/keys) adresinde anahtar oluşturun.
2. Anahtarı yalnızca kökteki `.env` dosyasına yazın (`AI_PROVIDER=groq`,
   `GROQ_API_KEY=`). Arayüze yazmayın: her `VITE_` değeri herkese açıktır.
3. Backend'i yeniden başlatın. Docker'da:
   `docker compose --env-file .env -f docker/docker-compose.yml up -d --build backend`
4. `GET /api/v1/health` yanıtına bakın: `"ai_enabled": true`, Groq anahtarının
   yapılandırıldığını gösterir. Yanıtta anahtar, model veya adres yer almaz.

Ortamdaki bir `OPENAI_API_KEY` yok sayılır.

---

## 5. Yanıt doğrulama

Model, belgelenmiş alanlardan oluşan bir JSON nesnesiyle yanıt vermelidir
(`summary`, `analyst_note`, `key_findings`, `recommendations`,
`prioritized_recommendations`, `why_malicious`, `why_benign`, `weak_signals`,
`tags`, `ai_confidence`, `requires_human_review`, `interpreted_fields`,
`skipped_fields`). Tipler, uzunluklar, liste boyutları ve izinli değerler
denetlenir; örneğin öncelikler `critical|high|medium|low`, zayıf sinyal türleri
`weak_evidence|contradiction|single_source` olmalıdır ve 20 000 karakterden
uzun yanıt reddedilir. Bunlardan herhangi biri yanıtın **tamamını** reddeder
ve yerine deterministik analiz kullanılır.

`requires_human_review`: AI bir inceleme bayrağı ekleyebilir ama
deterministik kuralı asla kaldıramaz. Kural; kullanılabilir sağlayıcı verisi
yoksa ya da skor güçlü kanıt olmadan `HUMAN_REVIEW_MIN..HUMAN_REVIEW_MAX`
aralığındaysa inceleme ister (EICAR gibi bilinen test dosyaları hariç).

---

## 6. API ve arayüzde gösterim

`AIAnalysisDTO` (`web/schemas.py`) anlatı alanlarına ek olarak şunları taşır:

- `source`: `"ai"`, `"deterministic"` veya `null` (bkz. bölüm 2);
- `audit_trail`: yalnızca çağrı metadata'sı — `model`, `fields_sent`,
  `fields_redacted`, `prompt_tokens`, `completion_tokens`, `latency_s`,
  `timestamp`. Deterministik bir sonuçta da bulunabilir (çağrı yapıldı ama
  yanıtı kullanılmadı). İstem ve yanıt metinleri asla döndürülmez.

Web arayüzü doğrulanmış model yanıtını "Yapay zekâ yorumu", diğer her şeyi
"Kural tabanlı özet" başlığıyla gösterir.

CLI terminal çıktısı model tarafından yazılan "why" satırlarını
`(AI narrative)` olarak etiketler.

---

## 7. Önbellek

Anlatı, sonucun geri kalanıyla birlikte saklanır. Önbellek isabetinde skor
yeniden hesaplanır; gerçek bir AI anlatısı olduğu gibi korunur (yeni Groq
çağrısı yapılmaz), deterministik anlatı ise yeni skordan yeniden üretilir.
Yanıt doğrulamasından önceki önbellek kayıtları atılır (önbellek şema sürümü 2).

---

## 8. Sınırlamalar

- Alıntılanan sağlayıcı metni anlatıyı yine de yanıltabilir: prompt injection
  daraltılmıştır (alıntılama, temizleme, uzunluk sınırları, şema doğrulama),
  engellenmiş değildir. Anlatıyı kanıt değil, analist için bir taslak olarak
  değerlendirin.
- Model şemaya uysa bile hatalı ifade kullanabilir; kanıt deterministik
  gerekçeler ve sağlayıcı panelidir.
- Katman açıkken IOC değeri sistemin dışına çıkar (bölüm 3).
- Anlatılar Türkçedir: sistem istemi teknik terimleri İngilizce bırakan
  Türkçe metin ister ve deterministik yedek analiz de Türkçedir
  (`ioc_enricher/tests/test_ai_turkish.py`). Yanıt doğrulaması dili değil,
  yapıyı ve sınırları denetler.

---

## 9. İlgili Belgeler

- [Zenginleştirme Motoru](enrichment-engine.md)
- [Risk Puanlama](../scoring/risk-scoring.md)
- [Güvenlik Değerlendirmeleri](../security/considerations.md)
- [SECURITY.md](../../../SECURITY.md) — AI katmanı kontrolleri
