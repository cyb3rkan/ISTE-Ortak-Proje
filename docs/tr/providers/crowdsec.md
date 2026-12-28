# CrowdSec Sağlayıcısı

## 1. Genel Bakış

`providers/crowdsec.py`, bir IP adresinin itibarını
[CrowdSec CTI](https://docs.crowdsec.net/u/cti_api/intro) üzerinden sorar:
CrowdSec topluluğunun gördüğü saldırı davranışları, arka plan gürültüsü ve
adresin bilinen zararsız bir servise ait olup olmadığı (`false_positives`).
100 skor puanının en fazla 10'unu katar.

---

## 2. İstek ve kota

| Uç nokta | Kullanım |
|---|---|
| `GET https://cti.api.crowdsec.net/v2/smoke/{ip}` | IPv4 ve IPv6; anahtar `x-api-key` başlığında |

Ücretsiz (Community) anahtarın kotası **ayda 120 istektir**. Bu yüzden bir
arama tam olarak bir istektir: HTTP katmanı isteği yeniden denemez.

HTTP 429 dakikalık limit sayılmaz: "aylık kota dolmuş olabilir" kabul edilir.
Sağlayıcı sonucu `rate_limited`, eksik yanıtın durumu `failed`, nedeni
`monthly_quota` olur; satır beklemede kalmaz ve bu sonuç için yeniden
sorulmaz. Aynı anahtarla bir saat boyunca hiç istek gönderilmez, sonra tek bir
istek dener. Kota yenilendikten sonra eski bir sonucu tamamlamak için IOC'yi
önbelleksiz yeniden sorgulayın.

Kaydedilen bir anahtarı doğrulamak da kotadan bir istek harcar.

---

## 3. Normalleştirilmiş veri

| Alan | Anlamı | Doğrulama |
|---|---|---|
| `reputation` | `malicious`, `suspicious`, `known`, `safe`, `benign`, `unknown` | zorunlu |
| `confidence` | `low`, `medium`, `high`, `none` veya null | kanıt |
| `background_noise` | `low`, `medium`, `high`, `none` veya null | kanıt |
| `background_noise_score` | 0–10 veya null | kanıt |
| `scores_overall` | `aggressiveness`, `threat`, `trust`, `anomaly`, `total`: 0–5 veya null | kanıt |
| `behaviors`, `false_positives`, `classifications` | `{name, label}` listeleri, en fazla 30 kayıt | kanıt |
| `first_seen`, `last_seen` | ISO 8601 metni | bağlam |
| `proxy_or_vpn` | boolean; CrowdSec göndermezse null | bağlam |
| `as_name`, `as_num`, `country` | ağ adı, AS numarası, iki harfli ülke kodu | bağlam |

Bir kanıt alanı belgelenmemiş bir değer taşırsa bütün yanıt geçersiz sayılır.
Yanlış tipteki bir bağlam alanı yalnızca null olur.

AI katmanı itibar, güven, gürültü, skorlar, tarihler, AS numarası ve ülkeyi
olgu olarak; `as_name` ile liste kayıtlarının adlarını alıntı metni olarak
alır.

---

## 4. Durumlar

| Durum | Sonuç |
|---|---|
| Geçerli yanıt | `success` |
| HTTP 404 — "CrowdSec has no record of this IP." | `not_found` (iki yönde de kanıt yok) |
| Beklenmeyen değer | `error` ("Invalid response from CrowdSec: …") |
| HTTP 403 | `error`; CrowdSec geçersiz anahtarı böyle reddeder, anahtar doğrulaması `invalid` verir |
| HTTP 429 | `rate_limited`, neden `monthly_quota` |
| Diğer 4xx / 5xx | `error` (`HTTP <kod>`) |

---

## 5. Puanlama

| Yanıt | Puan |
|---|---|
| dolu `false_positives`, ya da `reputation` `safe` / `benign` | 0; IP/domain floor'u uygulanmaz, floor gerekiyorsa sonuç insan incelemesine gider |
| `reputation: malicious` | 10 |
| `reputation: suspicious` | 3 |
| diğer | 0 |

Puanlar geçicidir; katsayıyı doğruluk regresyonu belirleyecek.
`false_positives` itibardan önce gelir: CrowdSec bu etiketi taşıyan bir IP'nin
zararlı sayılmaması gerektiğini belirtir. `unknown` hüküm sayılmaz.

10 puanlık bir sonuç tespit güvenine ayrıca 0,20 ekler. CrowdSec'in güvenilir
saymadığı bir IP'deki `…:scan` davranışları MITRE T1595 Active Scanning'e
(dayanak `observed`) eşlenir.

---

## 6. Dikkat edilecekler

- `known` "güvenli" demek değildir: CrowdSec IP'yi tanır ama hüküm vermez.
- Güvenilir servisler (CDN'ler, bulut) kötüye kullanılabilir; 0 puan bir
  allowlist değil, bağlamdır.
- CrowdSec dokümanı IPv6 desteğini ve bilinmeyen bir IP'nin yanıtını açıkça
  belirtmez.

---

## 7. İlgili Belgeler

- [Frontend sözleşmesi](crowdsec-api-contract.md)
- [Sağlayıcı Genel Bakışı](overview.md)
- [Risk Puanlama](../scoring/risk-scoring.md)
- [MITRE Eşleme](../features/mitre-mapping.md)
- [Test: test_providers](../tests/test_providers.md)
