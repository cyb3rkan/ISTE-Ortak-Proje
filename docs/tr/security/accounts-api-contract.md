# Hesap API sözleşmesi (kayıt, e-posta doğrulama, giriş, parola sıfırlama)

Durum: **Aşama 1 — backend.** Frontend bu sözleşmeye göre geliştirilir; değişiklik
olursa bu dosya güncellenir.

Tüm yollar `{api_prefix}/auth` (varsayılan `/api/v1/auth`) altındadır. Tüm
gövdeler JSON'dur. Bilinmeyen alan içeren istekler **422** ile reddedilir
(`extra="forbid"`) — örneğin `role` alanı gönderilemez.

## Hata biçimi

Bütün hatalar mevcut RFC 7807 biçimindedir (`application/problem+json`):

```json
{ "type": "https://errors.ioc-enricher.local/<kod>", "title": "...", "status": 400,
  "detail": "...", "instance": "/api/v1/auth/...", "request_id": "..." }
```

Frontend `type` alanının son parçasına (`<kod>`) göre dallanmalıdır; `detail`
Türkçe ve kullanıcıya gösterilebilir ama sabit değildir.

| HTTP | `<kod>`                       | Anlamı |
|------|-------------------------------|--------|
| 400  | `invalid-code`                | Kod yanlış, süresi dolmuş, kullanılmış, deneme hakkı bitmiş **veya** e-posta bilinmiyor (hepsi aynı yanıt). |
| 401  | `authentication-required`     | Geçersiz kullanıcı adı/e-posta veya parola (genel mesaj). |
| 403  | `email-not-verified`          | Parola doğru ama e-posta doğrulanmamış. Giriş yapılamaz. |
| 404  | `http-404`                    | Kullanıcı auth'u kapalı; `POST /register` için ayrıca kayıt kapalı. Doğrulama/sıfırlama uçları kayıt kapalıyken de mevcut hesaplar için çalışır. |
| 409  | `username-taken`              | Kullanıcı adı kullanımda veya ayrılmış. |
| 422  | `request-validation`          | Alan doğrulaması (biçim, parola politikası, bilinmeyen alan). `errors[]` listesi döner. |
| 429  | `rate-limit`                  | Hız sınırı; `Retry-After` başlığı vardır. |
| 503  | `authentication-unavailable`  | JWT yapılandırması veya hesap veritabanı kullanılamıyor. |

## Roller

| Rol       | Arayüz etiketi     | Yetki |
|-----------|--------------------|-------|
| `user`    | Normal Kullanıcı   | Korumalı rotalar (enrich, toplu analiz, raporlar, sağlayıcılar); sade rapor görünümü. |
| `analyst` | SOC Ekip Üyesi     | `user` ile aynı API yetkileri; teknik rapor görünümü. |
| `admin`   | Yönetici           | Yukarıdakiler + önbellek temizleme + `/admin/users` kullanıcı yönetimi. |

Public kayıt **her zaman** `user` rolü verir. Kayıtta SOC (`analyst`)
seçilirse bu yalnızca **talep** olarak kaydedilir; yönetici onaylayana kadar
hesap `user` kalır. `admin` hiçbir zaman talep edilemez.

## `UserInfo` (genişletildi — eklemeli, kırıcı değil)

```json
{ "username": "ayse", "role": "user", "email": "ayse@example.com", "email_verified": true,
  "role_request": "analyst" }
```

`role_request` yalnızca bekleyen bir SOC talebi varsa yer alır (`"analyst"`);
yoksa alan yanıtta bulunmaz.

`email` ve `email_verified` env tabanlı başlangıç (bootstrap) admin için
**yanıtta hiç yer almaz** (bootstrap yanıtı eskisiyle birebir aynı:
`{ "username", "role" }`). Frontend bu alanları opsiyonel kabul etmelidir.
`/auth/login`, `/auth/refresh` (`user` alanı) ve `/auth/me` aynı modeli
kullanır.

## Uç noktalar

### `GET /auth/registration`
Kimlik doğrulama gerektirmez. Kayıt ekranını göstermek için.
- **200** `{ "registration_enabled": bool, "email_delivery": "configured" | "not_configured" }`
- **404** kullanıcı auth'u kapalı.
- `registration_enabled` yalnızca kayıt açık **ve** hesap veritabanı yapılandırılmışsa `true`.

### `POST /auth/register`
İstek: `{ "username": str, "email": str, "password": str, "requested_role"?: "user" | "analyst" }`
- `requested_role`: opsiyonel, varsayılan `"user"`. `"analyst"` = SOC Ekip Üyesi talebi (yetki vermez). Başka her değer (`"admin"` dahil) **422**. `role` alanı gönderilemez (422).
- `username`: 3–32 karakter, `^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$`, büyük/küçük harf duyarsız benzersiz.
- `email`: en fazla 254 karakter, geçerli adres biçimi; küçük harfe normalize edilir.
- `password`: 12–128 karakter; kullanıcı adını veya e-postanın yerel kısmını içeremez; yalnızca boşluk olamaz.

Yanıt — **202**:
```json
{ "status": "verification_pending", "email_delivery": "configured" | "not_configured" }
```
- E-posta zaten kayıtlıysa **aynı 202** döner (hesap oluşturulmaz; e-posta
  yapılandırılmışsa adres sahibine bilgilendirme gönderilir). Böylece e-posta
  varlığı sızmaz.
- `email_delivery: "not_configured"` ise hesap oluşturulur ama **kod
  gönderilmemiştir**; UI "gönderildi" dememeli. Giriş, doğrulama yapılana kadar
  `403 email-not-verified` döner.
- Hatalar: 404, 409 `username-taken`, 422, 429, 503.

### `POST /auth/verify-email`
İstek: `{ "email": str, "code": "8 haneli rakam" }`
- **200** `{ "email_verified": true }`
- Hatalar: 400 `invalid-code`, 404, 422, 429, 503.

### `POST /auth/resend-verification`
İstek: `{ "email": str }`
- **202** `{ "status": "accepted", "email_delivery": "configured" | "not_configured" }` — hesap var/yok, doğrulanmış/değil fark etmeksizin aynı yanıt.
- Yeni kod öncekileri geçersiz kılar. 60 sn içinde tekrar istenirse yeni kod üretilmez (yanıt yine 202).
- Hatalar: 404, 422, 429, 503.

### `POST /auth/login` (mevcut, genişletildi)
İstek: `{ "username": str, "password": str }` — `username` alanı kullanıcı adı **veya** e-posta kabul eder.
- **200** mevcut `TokenResponse` (`access_token`, `token_type`, `expires_in`, `user: UserInfo`) + refresh ve CSRF cookie'leri (değişmedi).
- Hatalar: 401 (genel), 403 `email-not-verified`, 404, 422, 429, 503.

### `POST /auth/forgot-password`
İstek: `{ "email": str }`
- **202** `{ "status": "accepted", "email_delivery": "configured" | "not_configured" }` — her durumda aynı.
- Hatalar: 404, 422, 429, 503.

### `POST /auth/reset-password`
İstek: `{ "email": str, "code": "8 haneli rakam", "new_password": str }` (parola politikası kayıtla aynı)
- **200** `{ "password_reset": true }`. Hesabın tüm mevcut oturumları geçersiz olur; e-posta doğrulanmış sayılır. Kullanıcı yeniden giriş yapmalıdır.
- Hatalar: 400 `invalid-code`, 404, 422, 429, 503.

`/auth/refresh`, `/auth/logout`, `/auth/me` davranışı değişmedi.

## Kodlar ve süreler

- **8 haneli** rakam (6 haneli kodlar 422 ile reddedilir); veritabanında yalnızca HMAC-SHA256 özeti saklanır.
- E-posta doğrulama: 30 dk, parola sıfırlama: 15 dk geçerli; en fazla 5 yanlış deneme; tek kullanımlık.

## Hesap başına sınırlar (güvenlik incelemesi sonrası)

- Bir hesap 24 saatte **doğrulama için 10, sıfırlama için 10 kod** alabilir
  (iki akışın hakları ayrıdır; biri diğerini tüketemez). Sınırı aşan resend /
  forgot istekleri yine aynı 202'yi döner ama kod gönderilmez. Kod başına 5
  tahmin hakkıyla bu, kaba kuvveti hesap başına günde 50 tahminle sınırlar
  (8 haneli kodla günlük başarı olasılığı ~5×10⁻⁷).
- Hesap **kilitlenmez**: yanlış tahminler, sahibinin aldığı geçerli kodu asla
  engellemez (kimlik doğrulamasız hesap kilitleme saldırısına kapalı).
- **Hiç doğrulanmamış hesaplar oluşturulduktan 24 saat sonra** yeni doğrulama
  kodu almaz ve son kodlarının süresi dolunca silinir; kullanıcı adı ve e-posta
  yeniden kayda açılır. Süre uzatılamaz (başkasının e-postasını işgal etmeyi önler).
- `IOC_WEB_SMTP_SECURITY=none` (şifresiz SMTP) debug dışında yalnızca yerel
  adreslere izin verir (`localhost`, `127.0.0.1`, `::1`, `host.docker.internal`).

## Hız sınırları (istemci başına, dakikada)

- `register`, `resend-verification`, `forgot-password`: 5 (`IOC_WEB_ACCOUNT_RATE_LIMIT_PER_MIN`)
- `verify-email`, `reset-password`: 10 (`IOC_WEB_CODE_RATE_LIMIT_PER_MIN`)
- `login`: mevcut 10.

## Yapılandırma (backend)

- `IOC_WEB_REGISTRATION_ENABLED` — varsayılan `false` (kayıt uçları 404).
- `IOC_WEB_ACCOUNTS_DB_PATH` — SQLite dosyası; varsayılan `<IOC_ENRICHER_DATA_DIR>/accounts.db`.
- `IOC_WEB_SMTP_HOST`, `IOC_WEB_SMTP_PORT` (587), `IOC_WEB_SMTP_USERNAME`,
  `IOC_WEB_SMTP_PASSWORD`, `IOC_WEB_SMTP_FROM`, `IOC_WEB_SMTP_SECURITY`
  (`starttls` | `ssl` | `none`), `IOC_WEB_SMTP_TIMEOUT_SECONDS` (10).
  `HOST` ve `FROM` yoksa e-posta `not_configured` sayılır.

## Yönetici kullanıcı yönetimi — `/admin/users`

Tüm yollar `{api_prefix}/admin/users` altında; yalnızca `admin` rolündeki
kullanıcı JWT'si (`Authorization: Bearer`). Kullanıcı auth'u kapalıysa 404,
token yoksa 401 `authentication-required`, admin değilse 403
`authentication-forbidden`.

`AdminUser`:
```json
{ "id": 7, "username": "ayse", "email": "ayse@example.com", "role": "user",
  "email_verified": true, "is_active": true, "requested_role": "analyst" | null,
  "created_at": "2026-10-31T01:57:04Z" }
```
Env tabanlı başlangıç (bootstrap) admin listede yer almaz.

| Uç nokta | İstek | Yanıt |
|----------|-------|-------|
| `GET /admin/users` | — | **200** `{ "users": AdminUser[] }` |
| `POST /admin/users/{id}/role` | `{ "role": "user" \| "analyst" \| "admin" }` | **200** `AdminUser` (bekleyen talep kapanır) |
| `POST /admin/users/{id}/role-request` | `{ "decision": "approve" \| "reject" }` | **200** `AdminUser` |
| `POST /admin/users/{id}/status` | `{ "is_active": bool }` | **200** `AdminUser` |

Hatalar:
- 403 `self-action-forbidden` — yönetici kendi hesabını değiştiremez.
- 403 `admin-protected` — admin hesaplarını değiştirmek ve `admin` rolünü vermek yalnızca bootstrap admin'e açık.
- 404 `http-404` — kullanıcı bulunamadı. 409 `no-pending-request` — bekleyen talep yok. 422 — geçersiz gövde veya `id`.

Rol ve durum değişiklikleri mevcut oturumlara **hemen** yansır (her istek
hesabın güncel rolünü okur); pasifleştirilen hesabın oturumları ve girişi 401 alır.

## Kullanıcının kendi provider API key'leri — `/me/provider-keys`

Oturum açmış **kayıtlı** hesap (her rol) yalnızca kendi key'lerini yönetir.
Env tabanlı başlangıç yöneticisi için 403 `stored-account-required`; token
yoksa (veya yalnızca `X-API-Key` varsa) 401. Kullanıcı auth'u kapalıysa 404.

`ProviderKey`:
```json
{ "provider": "virustotal", "name": "VirusTotal",
  "status": "not_configured | saved_unverified | verified | invalid | permission_denied | rate_limited | provider_unreachable | unexpected_error",
  "last4": "cdef" | null, "updated_at": "2026-10-31T10:00:00Z" | null,
  "checked_at": "2026-10-31T10:05:00Z" | null, "server_key_configured": true }
```
`provider` ∈ `virustotal, abuseipdb, shodan, otx, greynoise, zerobounce`.
Ham key **hiçbir yanıtta dönmez**; `last4` yalnızca 16+ karakterli key'lerde dolu.

| Uç nokta | İstek | Yanıt |
|----------|-------|-------|
| `GET /me/provider-keys` | — | **200** `{ "encryption_configured": bool, "keys": ProviderKey[6] }` |
| `POST /me/provider-keys/{provider}` | `{ "api_key": str }` (8–256, boşluksuz ASCII) | **200** `ProviderKey` (`saved_unverified`) |
| `POST /me/provider-keys/{provider}/check` | — | **200** `ProviderKey` (gerçek provider sonucu) |
| `DELETE /me/provider-keys/{provider}` | — | **200** `ProviderKey` (`not_configured`) |

Hatalar: 422 (biçim / bilinmeyen provider), 409 `provider-key-not-configured`
(kayıtlı key yokken doğrulama), 503 `authentication-unavailable` (şifreleme
anahtarı yapılandırılmamış — key kaydedilmez), 429 (dakikada 10).

Doğrulama provider'a tek bir zararsız istek atar (`8.8.8.8`; ZeroBounce için
kredi harcamayan sandbox adresi `valid@example.com`). `verified` yalnızca bu
kontrolden gelir.

**Analizde kullanım:** Kullanıcının key'i olan provider'larda o key, olmayanlarda
sunucu (`.env`) key'i kullanılır. Kendi key'iyle yapılan analizler yalnızca o
kullanıcının cache'inde tutulur; paylaşılan cache'ten sonuç almaz, paylaşılan
cache'e yazmaz. Key'ler AES-256-GCM ile şifrelenir (`IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY`).
