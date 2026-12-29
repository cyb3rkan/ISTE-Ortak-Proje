# CrowdSec — frontend sözleşmesi

GreyNoise kalktı, yerine CrowdSec geldi. Bu belge arayüzün görebileceği alan
adlarını ve değerleri listeler. Sağlayıcının kendisi: [crowdsec.md](crowdsec.md).

| | Değer |
|---|---|
| Provider kimliği (`/me/provider-keys/{provider}`, `risk.breakdown`) | `crowdsec` |
| Görünen ad (`providers[].name`, `completion.providers[].name`, `unavailable_providers`) | `CrowdSec` |
| IOC türleri | yalnızca `ipv4`, `ipv6` |
| En yüksek puan | 10 (`malicious` 10, `suspicious` 3, diğerleri 0) |

## 1. `providers[].data_summary`

Alan yanıtta yoksa `null` olabilir; listeler boş olabilir.

| Alan | Tip ve değerler | Sade görünüm (`user`) |
|---|---|:---:|
| `reputation` | `malicious` · `suspicious` · `known` · `safe` · `benign` · `unknown` | ✅ |
| `background_noise` | `high` · `medium` · `low` · `none` · `null` | ✅ |
| `false_positives` | `{name, label}[]`; `label` null olabilir | ✅ |
| `last_seen` | ISO 8601 metni · `null` | ✅ |
| `first_seen` | ISO 8601 metni · `null` | — |
| `confidence` | `high` · `medium` · `low` · `none` · `null` | — |
| `background_noise_score` | sayı 0–10 · `null` | — |
| `scores_overall` | `{aggressiveness, threat, trust, anomaly, total}`, her biri 0–5 · `null` | — |
| `behaviors` | `{name, label}[]`, ör. `ssh:bruteforce` | — |
| `classifications` | `{name, label}[]`, ör. `proxy:tor`, `proxy:vpn` | — |
| `proxy_or_vpn` | `true` · `false` · `null` (bilinmiyor; "hayır" değil) | — |
| `as_name` / `as_num` | metin / tam sayı · `null` | — |
| `country` | iki harfli ülke kodu · `null` (`country_code` değil) | — |

`none`, gürültü yok demektir; `null`, bilgi yok demektir. `reputation` alanı
VirusTotal ve OTX'te **sayıdır**, CrowdSec'te metindir.

`false_positives` doluysa veya `reputation` `safe` / `benign` ise CrowdSec
IP'yi zararsız sayar: puan 0 olur ve VirusTotal tespitleriyle çelişirse
`risk.requires_human_review: true`, `risk.review_cause: "conflict"` döner.

## 2. `providers[].status`

| `status` | Anlamı |
|---|---|
| `success` | yanıt var |
| `not_found` | CrowdSec'te kayıt yok (temiz demek değil) |
| `rate_limited` | aylık kota dolmuş olabilir (bkz. bölüm 3) ya da kendi dakikalık sınırımız |
| `error` | reddedilen anahtar, beklenmeyen yanıt, HTTP hatası |
| `timeout` | yanıt gelmedi |

## 3. Yeni neden: `monthly_quota`

`completion.providers[].reason` artık `monthly_quota` da olabilir. **Her zaman**
`state: "failed"` ile gelir ve `retry_after_seconds` `null` olur: satır
bekliyor görünmemeli, otomatik tekrar istenmemeli. Önerilen metin: "Aylık kota
dolmuş olabilir". Diğer değerler değişmedi: `minute_limit`, `daily_quota`,
`temporary_error`, `attempts_exhausted`, `key_rejected`, `provider_error`.

```json
"completion": {
  "state": "failed", "retryable": false, "retry_after_seconds": null,
  "providers": [{
    "name": "CrowdSec", "state": "failed", "reason": "monthly_quota",
    "retry_after_seconds": null, "attempts": 0, "max_attempts": 3
  }]
}
```

Aynı sonuçta başka bir sağlayıcı bekliyorsa üst düzey `state` yine `pending`
olur; CrowdSec satırı kendi `state` değerine göre gösterilmelidir.

## 4. Anahtar yönetimi

`GET /me/provider-keys` altı anahtar döndürmeyi sürdürür; `greynoise` yerine
`crowdsec` gelir. `greynoise` ile istek atmak 422 döndürür. Durum değerleri
aynıdır: `not_configured`, `saved_unverified`, `verified`, `invalid`,
`permission_denied`, `rate_limited`, `provider_unreachable`,
`unexpected_error`. Anahtar kaydedilmeden önce CrowdSec'te denenir: geçersiz
anahtar (422 `provider-key-invalid`) ve kotası dolmuş yeni anahtar (503
`provider-key-rate-limited`) kaydedilmez. Kaydetme ve "Doğrula" aylık 120
istekten birini harcar, otomatik tekrarlanmaz; son 5 dakikada doğrulanmış aynı
anahtar için istek atılmaz. Kayıtlı GreyNoise anahtarları silindi.

## 5. Eski raporlar

GreyNoise varken kaydedilen raporlar açılmaya devam eder ve **olduğu gibi**
döner: `providers[].name: "GreyNoise"`, `data_summary` içinde
`classification`, `noise`, `riot`, `last_seen` (analist/admin için ayrıca
`first_seen`, `name`, `tags`, `actor`, `category`, `tor`, `vpn`,
`organization`, `asn`, `country_code`) ve `risk.breakdown.greynoise`. Arayüz bu
adları okumayı bırakmamalıdır. Yeni sonuçlarda bulunmazlar; eski önbellek
kayıtları geçersizdir.

## 6. Örnek yanıt (analist görünümü, kısaltılmış)

```json
{
  "ioc": "203.0.113.7",
  "ioc_type": "ipv4",
  "risk": {
    "score": 10, "level": "LOW",
    "breakdown": {"virustotal": 0, "abuseipdb": 0, "shodan": 0, "otx": 0, "crowdsec": 10, "zerobounce": 0},
    "reasons": ["CrowdSec: IP zararlı olarak sınıflandırıldı."]
  },
  "providers": [{
    "name": "CrowdSec", "status": "success", "error": null, "response_time_ms": 210.4,
    "data_summary": {
      "reputation": "malicious", "confidence": "high",
      "background_noise": "high", "background_noise_score": 10,
      "scores_overall": {"aggressiveness": 5, "threat": 2, "trust": 4, "anomaly": 0, "total": 4},
      "behaviors": [
        {"name": "http:scan", "label": "HTTP Scan"},
        {"name": "ssh:bruteforce", "label": "SSH Bruteforce"}
      ],
      "false_positives": [],
      "classifications": [{"name": "proxy:vpn", "label": "VPN"}],
      "first_seen": "2026-05-28T16:00:00+00:00",
      "last_seen": "2026-12-15T05:45:00+00:00",
      "proxy_or_vpn": false, "as_name": "Example Hosting", "as_num": 64500, "country": "FR"
    }
  }]
}
```
