# Eksik provider sonuçlarını sonradan tamamlama (design)

**Tarih:** 2026-12-26 · **Durum:** onaylandı (2026-12-26)

## Neden
Ücretsiz VirusTotal (VT) limiti dakikada 4 istek. 50 IOC'lik analizde çoğu satır `rate_limited`
dönüyor ve bu eksik sonuç 24 saat önbellekte kalıyor. Amaç VT'yi atlamak değil, sonradan tamamlamak.

**Kapsam dışı:** kuyruk sistemi (Celery vb.), sunucuda arka plan işi, skor eşiklerinde değişiklik.

## Yaklaşım
Tamamlama, aynı isteğin `/enrich` veya `/enrich/batch` ile yeniden gönderilmesidir.
- Elenen: ayrı `/enrich/complete` endpoint'i. Aynı yetki, kota ve hata mantığını ikinci kez yazdırır.
- Elenen: sunucuda arka plan işi. Kuyruk sistemine yaklaşır, sayfa kapalıyken de kota harcar.

## Kurallar (kullanıcının sekiz şartı)

### 1. Kota muafiyetine sunucu karar verir
- IOC, çağıranın kendi önbellek alanında süresi geçmemiş ve okunabilir bir kayıtla bulunuyorsa 0 birim,
  yoksa 1 birim düşer. İstekte muafiyetle ilgili bir alan yoktur.
- Dakikalık istek sınırları (`/enrich` 30, `/enrich/batch` 5) muaf isteklere de uygulanır.
- Muaf sayılan kayıt sorgudan hemen önce silinir veya süresi dolarsa birim o anda düşülür. Kota yoksa
  provider'a gidilmez: toplu istekte `quota_exceeded` hatası, tekli istekte 429 döner.
- Süre bütçesi yüzünden işlenmeyen IOC'lerde yalnızca gerçekten düşülen birim iade edilir.

### 2. `use_cache`
- `false`: önbellekten okumaz, taze sorgular, sonucu önbelleğe yazar, 1 birim düşer.
- Tamamlama istekleri her zaman `use_cache: true` ile gider; ilk istek `false` olsa bile.
- CLI'daki önbelleksiz çalışma değişmez; bu kural web API'si içindir.

### 3. 24 saatlik süre uzamaz
Tamamlama ve AI güncellemesi, kaydın ilk `cached_at` değerini korur. Yalnızca taze sorgu yeni süre başlatır.

### 4. Aynı anda çalışan sekmeler
- VT için herhangi bir 60 saniyede en fazla 4 istek (key başına). Bugünkü sınırlayıcı ilk dakikada
  yaklaşık 7 isteğe izin veriyor. VT'de 5xx sonrası otomatik HTTP tekrarı da kapatılır, çünkü bu
  tekrarlar sınırlayıcıdan geçmiyor.
- Aynı kaydın tamamlanması kayıt başına kilitle sıraya girer. Bekleyen istek kilidi alınca kaydı yeniden
  okur; provider bu arada tamamlandıysa sorgu göndermez.
- Yazmadan önce diskteki kayıtla birleştirilir: istek başladıktan sonra gelmiş bir yanıt, eksik bir
  sonuçla ezilmez.
- **Sınır:** bu garanti tek backend process'i içindir (bugünkü çalışma şekli). Provider sınırlayıcısı
  bugün de process başınadır; birden fazla worker'a geçilirse ortak depoya taşınmalıdır.

### 5. Tamamlama döngüsü istek sınırını doldurmaz
- Sunucu bekleme süresini ve sıradaki parti boyutunu bildirir. Toplu bekleme en az 20 saniyedir, yani
  döngü dakikada en fazla 3 istek atar; yalnızca VT beklerken 1 istek atar.
- API 429 dönerse arayüz `retry_after_seconds` kadar bekleyip sürdürür. Döngüyü yalnızca "Durdur",
  bekleyen satır kalmaması veya sayfanın kapanması bitirir.

### 6. Deneme sınırı
- Geçici hatalar `timeout`, 5xx ve bağlantı hatasıdır. Bir provider bir IOC için 3 kez geçici hata
  verirse satır `failed` olur ("tamamlanamadı"). İlk analizdeki hata da sayılır.
- Limit nedeniyle gönderilmeyen veya 429 alan istekler sayılmaz; kaydın 24 saatlik süresi bunları sınırlar.
- 401/403 ve diğer kalıcı hatalar yeniden denenmez, doğrudan `failed` olur.
- `failed` satır `use_cache: false` ile yeniden analiz edilebilir (kotadan düşer).

### 7. AI yorumu
- Bekleyen provider varken kural tabanlı özet gösterilir, AI çağrılmaz.
- Yeni provider verisi gelince eski AI yorumu silinir; skor, MITRE ve özet yeniden hesaplanır.
- AI, bekleyen kalmayınca bir kez çağrılır. Yalnızca günlük kota bekleniyorsa eldeki veriyle çağrılır.

### 8. Raporlar
- Eksikken kaydedilen markdown raporda "VirusTotal bekleniyor", deneme sınırı dolduysa "VirusTotal
  tamamlanamadı" yazar. JSON raporda aynı bilgi `completion` alanındadır; süre alanları `null` olur.
- Tamamlanan satır yeni `report_id` alır. Arayüz yalnızca en son `report_id`'yi gösterir. Eski rapor
  silinmez, normal saklama süresinde kalır.

## Günlük kota
VT dokümanı dakikalık, günlük ve aylık kota için aynı 429 hatasını (`QuotaExceededError`) veriyor.
Bu yüzden ayrım bir **tahmindir**: 60 saniyelik beklemeden sonraki ilk istek de bu hatayı alırsa neden
`daily_quota` olur. Saatte bir ve 00:00 UTC'den hemen sonra tek istekle yeniden denenir. Arayüz "günlük
kota dolmuş olabilir" der.

## Key değişikliği
Önbellek alanı key kaydının sürümünü de içerir (key'in kendisini değil). Key değişince eski 401 sonucu
gelmez. Yan etkisi: bir key değiştirildiğinde o kullanıcının eski önbellek kayıtları kullanılmaz.

## API alanları
Mevcut alanlar değişmez. Yeni alanlar sade görünümde de bulunur. Backend ve frontend birlikte yayınlanır.

### `EnrichmentDTO.completion` (eksik yoksa `null`)
| Alan | Değer |
|---|---|
| `state` | `pending`: en az bir provider bekliyor · `failed`: bekleyen yok, tamamlanamayan var |
| `retryable` | `false`: önbellek kapalı, sonradan tamamlanamaz |
| `retry_after_seconds` | en erken deneme; `failed` ise veya raporda `null` |
| `providers[].name` | `VirusTotal` gibi, `providers` listesindeki ad |
| `providers[].state` | `pending` · `failed` |
| `providers[].reason` | `minute_limit` · `daily_quota` · `temporary_error` · `attempts_exhausted` · `key_rejected` · `provider_error` |
| `providers[].retry_after_seconds` | sayı veya `null` |
| `providers[].attempts`, `max_attempts` | geçici hata sayısı ve sınırı (3) |

### `BatchEnrichResponse.summary.completion` (her zaman bulunur)
| Alan | Değer |
|---|---|
| `pending`, `failed` | bu yanıttaki IOC sayısı |
| `daily_quota` | yalnızca günlük kotayı bekleyen IOC sayısı (`pending` içinde) |
| `next_batch_size` | sonraki istekte gönderilecek en fazla IOC; bu yanıtta bekleyen kalmasa da dolu gelir |
| `retry_after_seconds` | sonraki istekten önce bekleme, en az 20; bu yanıtta bekleyen kalmasa da dolu gelir, çünkü listede başka bekleyenler olabilir |
| `estimated_seconds` | bu yanıttaki bekleyenler için tahmini süre; yoksa 0, günlük kota bekleniyorsa `null` |

### Diğer
- `GET /providers` → `providers[].requests_per_minute`. Başlamadan önceki tahmin:
  `(ceil(VT destekli IOC / 4) - 1) * 60`; 50 IOC için 720 sn = 12 dk.
- Toplu `errors[].error_type` için yeni değerler: `quota_exceeded` ve `busy`.
- `busy`: aynı IOC başka bir istekte sorgulanıyor ve henüz sonuç yok; kotadan düşmez, birkaç saniye sonra
  yeniden gönderilir. Tekli istekte 429, `retry_after_seconds: 5` ve
  `type: https://errors.ioc-enricher.local/lookup-busy`; gerçek hız sınırı ve kota yanıtlarının türü
  `.../rate-limit` olarak kalır. Kayıt varsa beklemek yerine olduğu gibi döner. Sıra bekleme en fazla 15 saniye, kayıt başına en fazla 2 istek.

### Örnek: 50 IOC'nin ilk yanıtı (kısaltılmış)
```json
{
  "results": [
    {
      "ioc": "198.51.100.7",
      "ioc_type": "ipv4",
      "risk": {"score": 12, "level": "LOW", "verdict": "LOW",
               "evidence_status": "partial", "no_known_threat": false,
               "unavailable_providers": ["VirusTotal"]},
      "providers": [
        {"name": "AbuseIPDB", "status": "success", "data_summary": {"abuse_confidence_score": 10}},
        {"name": "VirusTotal", "status": "rate_limited", "data_summary": {}}
      ],
      "completion": {
        "state": "pending",
        "retryable": true,
        "retry_after_seconds": 52,
        "providers": [
          {"name": "VirusTotal", "state": "pending", "reason": "minute_limit",
           "retry_after_seconds": 52, "attempts": 0, "max_attempts": 3}
        ]
      },
      "report_id": null
    }
  ],
  "errors": [],
  "summary": {
    "total": 50, "unique": 50, "success": 50, "failed": 0,
    "duplicates_removed": 0, "deadline_exceeded": 0,
    "completion": {"pending": 46, "failed": 0, "daily_quota": 0,
                   "next_batch_size": 4, "retry_after_seconds": 52, "estimated_seconds": 712}
  }
}
```

### Örnek: tamamlanamayan satır
```json
"completion": {
  "state": "failed", "retryable": false, "retry_after_seconds": null,
  "providers": [
    {"name": "VirusTotal", "state": "failed", "reason": "attempts_exhausted",
     "retry_after_seconds": null, "attempts": 3, "max_attempts": 3}
  ]
}
```

## Frontend'in uyacağı kurallar
- `pending` satırda "VirusTotal bekleniyor", `failed` satırda "VirusTotal tamamlanamadı" yazar. İkisi de
  "temiz" veya kesinleşmiş "Düşük risk" gibi gösterilmez; `risk.level` tek başına kullanılmaz.
- Döngü: `retry_after_seconds` kadar bekle, en fazla `next_batch_size` bekleyen IOC'yi `use_cache: true`
  ve aynı rapor seçeneğiyle `/enrich/batch`'e gönder, satırları güncelle. Yanıttaki özet yalnızca
  gönderilen IOC'leri kapsar; toplam ilerlemeyi ve kalan süreyi arayüz kendi listesinden hesaplar.
- Sayfa kapandıysa aynı liste `use_cache: true` ile gönderilir; tamamlanan satırlar önbellekten gelir.
- CSV, JSON ve STIX çıktıları eksik ve tamamlanamayan provider'ları `completion` alanından yazar.

## Bilinen sınırlama
`use_cache: false` ile gelen taze sorgu, aynı IOC o sırada başka bir istekte sorgulanıyorsa sırasını en fazla
15 saniye bekler (sırada zaten 2 istek varsa hiç beklemez). Sıra gelmezse ve kayıt varsa önbellekteki sonuç
döner (`meta.from_cache: true`) ve istek yine 1 birim düşer. Kullanıcı kararıyla böyle bırakıldı (2026-12-26).

## Testler
Sahte HTTP yanıtı ve sahte saat; gerçek VT çağrısı yok. Sekiz kuralın her biri için en az bir test, ek
olarak: başka kullanıcının kaydı muafiyet sağlamaz; 60 saniyelik pencere eşzamanlı isteklerde aşılmaz; iki
eşzamanlı tamamlama tek sorgu gönderir; `completion` olmayan eski önbellek kayıtları ve raporlar okunur.
Ardından tüm backend test paketi çalıştırılır (kapsam en az %80).
