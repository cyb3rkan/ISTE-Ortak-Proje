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
| 403  | `system-admin-required`       | İşlem yalnızca `system` seviyesindeki yöneticiye açık. |
| 403  | `manager-admin-required`      | İşlem yalnızca `manager` seviyesindeki yöneticiye açık: SOC kararı, `user` ↔ `analyst` değişimi, `user` / `analyst` hesap işlemleri, duyuru yazma. `system` alır. |
| 403  | `admin-analysis-not-allowed`  | `admin` rolündeki oturum (iki seviye de) analiz başlatamaz, provider key kaydedemez ve doğrulayamaz. |
| 403  | `registration-closed`         | Yeni kayıtlar yönetici panelinden kapatılmış. |
| 404  | `http-404`                    | Kullanıcı auth'u kapalı; `POST /register` için ayrıca kayıt sunucu yapılandırmasında (env) kapalı. Doğrulama/sıfırlama uçları kayıt kapalıyken de mevcut hesaplar için çalışır. |
| 403  | `stored-account-required`     | İşlem kayıtlı (veritabanındaki) bir hesap ister; env başlangıç yöneticisi alır. |
| 403  | `provider-key-required`       | Analiz (`/enrich`, `/enrich/batch`) için kullanıcının doğrulanmış provider key'i yok. |
| 409  | `username-taken`              | Kullanıcı adı kullanımda veya ayrılmış. |
| 409  | `provider-key-in-use`         | Bu provider key'i başka bir hesapta kayıtlı (bir key yalnızca tek hesapta). |
| 409  | `provider-key-not-configured` | Kayıtlı key yokken doğrulama istendi. |
| 409  | `provider-key-changed`        | Key denenirken kayıtlı key değişti veya silindi; yeni key kaydedilmedi. |
| 422  | `provider-key-invalid`        | Provider key'i kabul etmedi; key kaydedilmedi. |
| 422  | `provider-key-permission-denied` | Provider key'in yetkisinin yetmediğini bildirdi; key kaydedilmedi. |
| 502  | `provider-error`              | Provider yanıt verdi ama key hakkında değil (5xx, beklenmeyen yanıt); key kaydedilmedi. |
| 503  | `provider-unreachable`        | Provider'dan yanıt alınamadı (DNS, TLS, bağlantı, zaman aşımı); key kaydedilmedi. |
| 422 / 503 | `provider-key-invalid` / `provider-unreachable` | Kota yenilemede de döner (bkz. "Provider kullanımı"). |
| 503  | `provider-key-rate-limited`   | Provider bu key'in limitinin dolduğunu bildirdi; key kaydedilmedi. |
| 503  | `provider-key-check-busy`     | İstek sunucunun kendi hız sınırlayıcısı nedeniyle **gönderilmedi**; key durumu değişmedi, biraz sonra denenmeli. |
| 429  | `ai-user-limit`, `ai-server-limit` | Kullanıcının / sunucunun günlük yapay zekâ yorumu hakkı doldu. |
| 503  | `ai-disabled`, `ai-provider-rate-limited`, `ai-key-invalid`, `ai-unreachable` | Yorum üretilemedi (bkz. "Yapay zekâ yorumu"). |
| 502  | `ai-answer-invalid`           | Yapay zekâ servisinin yanıtı kullanılamadı. |
| 409  | `ai-in-progress`, `ai-report-format`, `ai-insufficient-data` | Yorum hazırlanıyor / rapor JSON değil / raporda provider verisi yok. |
| 409  | `password-reset-not-allowed`  | Yönetici, pasif veya e-postası doğrulanmamış hesaba parola sıfırlama e-postası gönderemez. |
| 409  | `registration-locked`         | Kayıt env'de kapalı; panelden açılamaz. |
| 409  | `mfa-state`                   | Hesabın iki aşamalı doğrulama durumu işleme uygun değil (örn. sıfırlanacak MFA yok). |
| 409  | `role-request-not-allowed`    | Rol talebi yalnızca `user` rolündeki hesaplar için; ya da hesap bu sırada değişti. |
| 422  | `request-validation`          | Alan doğrulaması (biçim, parola politikası, bilinmeyen alan). `errors[]` listesi döner. |
| 422  | `validation`                  | Analizde IOC reddedildi; bu IOC türünü destekleyen kullanılabilir bir key'in yoksa da bu yanıt döner (bkz. "Analizde kullanım"). |
| 429  | `rate-limit`                  | Hız sınırı; `Retry-After` başlığı vardır. |
| 503  | `email-not-configured`        | İşlem e-posta gerektiriyor ama gönderim yapılandırılmamış. |
| 503  | `authentication-unavailable`  | JWT yapılandırması veya hesap veritabanı kullanılamıyor. |

## Roller

| Rol       | Arayüz etiketi     | Yetki |
|-----------|--------------------|-------|
| `user`    | Normal Kullanıcı   | Korumalı rotalar (enrich, toplu analiz, raporlar, sağlayıcılar); sade rapor görünümü. |
| `analyst` | SOC Ekip Üyesi     | `user` ile aynı API yetkileri; teknik rapor görünümü. |
| `admin`   | Yönetici           | Yönetim uçları; kapsamı `admin_level` belirler (bkz. [Yönetici seviyeleri](#yönetici-seviyeleri)). **Analiz yapamaz**, provider key kaydedemez ve doğrulayamaz (403 `admin-analysis-not-allowed`). Kendi eski raporlarını okuyabilir. |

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

`admin_level` yalnızca `role: "admin"` olduğunda yer alır: `"system"` veya
`"manager"`. Admin olmayanlarda alan yanıtta hiç bulunmaz.

`email` ve `email_verified` env tabanlı başlangıç (bootstrap) admin için
**yanıtta hiç yer almaz** (bootstrap yanıtı:
`{ "username", "role", "admin_level": "system" }`). Frontend bu alanları opsiyonel kabul etmelidir.
`/auth/login`, `/auth/refresh` (`user` alanı) ve `/auth/me` aynı modeli
kullanır.

## Uç noktalar

### `GET /auth/registration`
Kimlik doğrulama gerektirmez. Kayıt ekranını göstermek için.
- **200** `{ "registration_enabled": bool, "email_delivery": "configured" | "not_configured" }`
- **404** kullanıcı auth'u kapalı.
- `registration_enabled` yalnızca kayıt env'de **ve** yönetici panelinde açık, hesap veritabanı da kullanılabilirse `true`.
- Kayıt formu bu alana göre gösterilmelidir: panelden kapatma burada hemen görünür. Form açıkken kapatılırsa `POST /auth/register` 403 `registration-closed` döner.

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
  yapılandırılmışsa adres sahibine bilgilendirme gönderilir — aynı adrese 24 saatte
  en fazla bir kez, böylece tekrar kayıt denenerek adrese e-posta yağdırılamaz). Böylece e-posta
  varlığı sızmaz. Bu durumda istenen **kullanıcı adı da** doğrulanmamış bir
  hesabın tutacağı kadar (24 saat) ayrılır: aynı kullanıcı adıyla başka bir
  e-postayla tekrar denemek, e-posta kayıtlı olsun olmasın aynı
  `409 username-taken` yanıtını alır (iki adımlı çıkarım kapalı).
- `email_delivery: "not_configured"` ise hesap oluşturulur ama **kod
  gönderilmemiştir**; UI "gönderildi" dememeli. Giriş, doğrulama yapılana kadar
  `403 email-not-verified` döner.
- Hatalar: 403 `registration-closed`, 404, 409 `username-taken`, 422, 429, 503.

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
- **İki aşamalı doğrulamalı hesap:** parola doğruysa **200**
  `{ "mfa_required": true, "mfa_token": str, "expires_in": 300 }` döner;
  `access_token` ve cookie **verilmez**. İstemci kodu `/auth/login/mfa`'ya gönderir.

### `POST /auth/login/mfa`
İstek: `{ "mfa_token": str, "code": "6 haneli" }` veya `{ "mfa_token": str, "recovery_code": str }` (tam olarak biri).
- **200** `TokenResponse` + cookie'ler; oturum "MFA'dan geçti" olarak işaretlenir
  (token `mfa` claim'i, refresh'te korunur).
- **401** `authentication-required` — her hata için tek yanıt (yanlış/kullanılmış kod,
  süresi dolmuş veya kullanılmış `mfa_token`, parola o arada değişti).
- Bir kod bir kez geçer (zaman adımı kaydedilir, eskisi de geçmez); ±30 sn tolerans.
  Kurtarma kodları birer kez. Hesap başına 15 dakikada 5 veya 24 saatte 20 başarısız
  denemeden sonra doğru kod da reddedilir; 15 dakikalık sınıra ilk ulaşıldığında
  denetim kaydına `mfa-throttled` yazılır. `mfa_token` 5 dakika geçerli ve tek kullanımlıktır.
- Hız sınırı: `auth_code` kovası (`IOC_WEB_CODE_RATE_LIMIT_PER_MIN`).

### İki aşamalı doğrulama kurulumu — `/me/mfa`
Kullanıcı JWT'si gerekir; yönetici MFA zorunluluğu bu rotalara uygulanmaz.

| Uç nokta | İstek | Yanıt |
|----------|-------|-------|
| `GET /me/mfa` | — | **200** `{ "enabled", "pending", "recovery_codes_left" }` |
| `POST /me/mfa/setup` | `{ "password" }` | **200** `{ "secret": base32, "otpauth_uri" }` (bekleyen kurulum; parola istenir, çalınmış bir access token tek başına yetmez) |
| `POST /me/mfa/activate` | `{ "code" }` | **200** `{ "recovery_codes": [10 kod] }` — bir kez gösterilir |
| `POST /me/mfa/disable` | `{ "password", "code" \| "recovery_code" }` | **200** `{ "enabled": false }` |

- Secret yalnızca şifreli saklanır (AES-GCM, hesaba bağlı AAD;
  `IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY`). Anahtar yoksa 503 `mfa-unavailable` —
  düz metne düşülmez. Kurtarma kodlarının yalnızca HMAC özeti tutulur.
- Hatalar: 400 `invalid-code`, 403 `invalid-current-password`, 403
  `stored-account-required` (bootstrap admin), 409 `mfa-state` (zaten etkin /
  bekleyen kurulum yok / etkin değil), 503 `mfa-unavailable`.
- Etkinleştirmeden önce açılmış oturum MFA'dan geçmemiş sayılır: yönetici,
  yönetim sayfaları için yeniden giriş yapmalıdır.

### `POST /auth/forgot-password`
İstek: `{ "email": str }`
- **202** `{ "status": "accepted", "email_delivery": "configured" | "not_configured" }` — her durumda aynı.
- Hatalar: 404, 422, 429, 503.

### `POST /auth/reset-password`
İstek: `{ "email": str, "code": "8 haneli rakam", "new_password": str }` (parola politikası kayıtla aynı)
- **200** `{ "password_reset": true }`. Hesabın tüm mevcut oturumları geçersiz olur; e-posta doğrulanmış sayılır. Kullanıcı yeniden giriş yapmalıdır.
- Hatalar: 400 `invalid-code`, 404, 422, 429, 503.

### Hesap sahibinin kendi hesabı — `/me`

Tümü geçerli bir access token (`Authorization: Bearer …`) ve **kayıtlı** bir
hesap ister; env başlangıç yöneticisi 403 `stored-account-required` alır.
Mevcut parola yanlışsa **403** `invalid-current-password` döner (401 değil:
istemci bunu oturumun düştüğü sanmamalı). Parola soran uçlar `login` hız
sınırı kovasını, `/me/email/confirm` kod kovasını kullanır.

| Uç | İstek | Başarı |
|---|---|---|
| `POST /me/password` | `{ "current_password": str, "new_password": str }` (parola politikası kayıtla aynı) | **200** `TokenResponse` — diğer tüm oturumlar düşer, bu cihaz yeni token alır (yeni oturum ailesi) |
| `POST /me/email` | `{ "new_email": str, "current_password": str }` | **202** `{ "status": "accepted" }` — her durumda aynı; adres başka hesaptaysa e-posta gönderilmez. Kod YENİ adrese gider (8 hane, 30 dk) |
| `POST /me/email/confirm` | `{ "code": "8 haneli rakam" }` | **200** `{ "done": true }` — adres değişir; eski adrese kod içermeyen bilgilendirme gider |
| `POST /me/role-request` | `{ "role": "analyst" }` | **200** `{ "role": "user", "requested_role": "analyst" }` — SOC rolü talebi; yetki vermez, yönetici onayını bekler |
| `POST /me/sessions/revoke` | — | **200** `{ "done": true }` — bu cihaz dahil tüm oturumlar düşer; cookie'ler temizlenir |
| `DELETE /me` | `{ "current_password": str }` | **200** `{ "done": true }` — hesap, kodları ve provider key'leri silinir; kullanıcı adı 24 saat rezerve kalır. Yönetici hesabı kendini silemez (403 `admin-protected`) |

Hatalar: 400 `invalid-code` (yalnız confirm), 401, 403 (yukarıdakiler),
409 `role-request-not-allowed` (yalnız role-request),
422 `request-validation` (alan sebepleri `errors[]` içinde), 429, 503
(e-posta gönderimi yapılandırılmamışsa `/me/email`).

**SOC rolü talebi (`POST /me/role-request`).** Kayıtta SOC seçmemiş bir
`user` hesabı sonradan da SOC (`analyst`) rolünü talep edebilir; kayıttaki
taleple aynı şekilde işler:

- Yalnızca `"analyst"` istenebilir; başka her değer (`"admin"` dahil) **422**.
- Talep yetki vermez: hesap, yönetici onaylayana kadar `user` kalır. Bekleyen
  talep `UserInfo.role_request` ve `AdminUser.requested_role` alanlarında görünür.
- Bekleyen talep varken tekrar istemek bir şey değiştirmez (aynı **200**).
- Hesap `user` değilse (zaten `analyst` / `admin`) veya istek sırasında hesap
  değiştiyse (karar verildi, rol değişti, pasifleştirildi) **409**
  `role-request-not-allowed`. Env başlangıç yöneticisi 403 `stored-account-required`.
- Talep denetim kaydına `role-request-submitted` (`user->analyst`) olarak yazılır.
- Yönetici `POST /admin/users/{id}/role-request` ile `approve` (rol `analyst`
  olur) veya `reject` (talep kapanır, rol değişmez) kararı verir; bekleyen talep
  yoksa **409** `no-pending-request`. Rol değişikliği mevcut oturumlara hemen
  yansır.

`POST /me/email` yeni kod üretemezse (son 60 sn içinde bu hesaba bir kod
gitmişse ya da günlük kod hakkı dolmuşsa) **429** + `Retry-After` döner;
202 yalnızca kod gerçekten gönderilmek üzereyse (veya adres başka bir
hesaptaysa) döner.

Not: e-posta değişikliği kodu, e-posta doğrulama koduyla aynı günlük 10
kod hakkından düşer. Kodun özeti gönderildiği **adrese bağlıdır**: bekleyen
adres sonradan değiştirilirse eski kod geçersiz olur (doğrulanmamış bir
adrese geçiş yapılamaz) ve bu kod `/auth/verify-email` ile kullanılamaz.

`/auth/refresh` ve `/auth/me` davranışı değişmedi. `/auth/logout`, refresh
token'a ek olarak `Authorization: Bearer …` başlığında sunulan access token'ı
da iptal eder (kalan ömrü boyunca 401); başlık yoksa yalnızca refresh token
iptal edilir.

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
  kodu almaz; bu sınırdan önce gönderilen kodlar da en geç bu sınırda geçersiz
  olur. Hesap tam olarak 24. saatte silinir; kullanıcı adı ve e-posta yeniden
  kayda açılır. Süre uzatılamaz (başkasının e-postasını işgal etmeyi önler).
- `IOC_WEB_SMTP_SECURITY=none` (şifresiz SMTP) debug dışında yalnızca yerel
  adreslere izin verir (`localhost`, `127.0.0.1`, `::1`, `host.docker.internal`).

## Hız sınırları (istemci başına, dakikada)

- `register`, `resend-verification`, `forgot-password`: 5 (`IOC_WEB_ACCOUNT_RATE_LIMIT_PER_MIN`)
- `verify-email`, `reset-password`: 10 (`IOC_WEB_CODE_RATE_LIMIT_PER_MIN`)
- `login`: mevcut 10.
- `/reports/{id}/ai-comment`: 5 (sabit); ayrıca **hesap başına** 5, adres veya tarayıcı değişse de.
- `/me/provider-usage/{provider}/refresh`: hesap ve provider başına 10 dakikada bir dış istek.
- `/admin/users/{id}/sessions/revoke`, `/password-reset` ve `/mfa/reset` (toplam): 5; `/admin/audit/export`: 5 (`IOC_WEB_ACCOUNT_RATE_LIMIT_PER_MIN`)

## Yapılandırma (backend)

- `IOC_WEB_REGISTRATION_ENABLED` — varsayılan `false` (kayıt uçları 404).
- `IOC_WEB_ACCOUNTS_DB_PATH` — SQLite dosyası; varsayılan `<IOC_ENRICHER_DATA_DIR>/accounts.db`.
- `IOC_WEB_SMTP_HOST`, `IOC_WEB_SMTP_PORT` (587), `IOC_WEB_SMTP_USERNAME`,
  `IOC_WEB_SMTP_PASSWORD`, `IOC_WEB_SMTP_FROM`, `IOC_WEB_SMTP_SECURITY`
  (`starttls` | `ssl` | `none`), `IOC_WEB_SMTP_TIMEOUT_SECONDS` (10).
  `HOST` ve `FROM` yoksa e-posta `not_configured` sayılır.
- `IOC_WEB_REQUIRE_ADMIN_MFA` — varsayılan `true`: yönetici rotaları
  (`/admin/*`, `DELETE /cache` kullanıcı yolu) MFA'dan geçmiş oturum ister;
  aksi halde 403 `mfa-required`. `false` iken MFA isteğe bağlıdır (açan hesap
  yine girişte kod girer).
- `IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET` — env bootstrap admin'in base32 TOTP
  secret'ı (`python -m ioc_enricher.web.api.security.totp` üretir). Yoksa veya
  geçersizse (128 bitten kısa) bootstrap admin MFA'sız sayılır; zorunluluk
  açıkken yönetim rotalarına giremez. Bootstrap admin için kurtarma kodu yoktur:
  kayıp cihazda secret env'de değiştirilir.

## Yönetici seviyeleri

`users.role` değerleri değişmedi; `admin` rolü iki seviyeye ayrılır:

- `system` — env tabanlı başlangıç (bootstrap) yöneticisi.
- `manager` — veritabanındaki `admin` rolündeki hesaplar.

| İşlem | Uç nokta | `manager` | `system` |
|-------|----------|:---------:|:--------:|
| Hesapları listeleme (tüm hesaplar) | `GET /admin/users` | ✓ | ✓ |
| SOC talebi kararı | `POST /admin/users/{id}/role-request` | ✓ | 403 `manager-admin-required` |
| `user` ↔ `analyst` değişimi | `POST /admin/users/{id}/role` | ✓ | 403 `manager-admin-required` |
| Hesabı `admin` yapma, admin'i `user` / `analyst`'e döndürme | `POST /admin/users/{id}/role` | 403 `admin-protected` | ✓ |
| `user` / `analyst` hesabında durum, oturum kapatma, parola sıfırlama, MFA sıfırlama | `POST /admin/users/{id}/status`, `/sessions/revoke`, `/password-reset`, `/mfa/reset` | ✓ | 403 `manager-admin-required` |
| `admin` hesabında aynı işlemler | aynı uçlar | 403 `admin-protected` | ✓ |
| Hesap silme (her rol) | `DELETE /admin/users/{id}` | 403 `system-admin-required` | ✓ |
| Duyuru yazma / kaldırma | `PUT`, `DELETE /admin/announcement` | ✓ | 403 `manager-admin-required` |
| Denetim kaydını okuma | `GET /admin/audit` | yalnızca `user` / `analyst` işlemleri ve duyurular | tamamı |
| Denetim kaydını CSV indirme | `GET /admin/audit/export` | 403 `system-admin-required` | ✓ |
| Önbelleği temizleme | `DELETE /cache?confirm=true` | 403 `system-admin-required` | ✓ |
| Sistem özeti | `GET /admin/system` | 403 `system-admin-required` | ✓ |
| Kayıtları aç / kapat | `PUT /admin/settings/registration` | 403 `system-admin-required` | ✓ |
| Analiz, provider key kaydetme / doğrulama | `POST /enrich`, `/enrich/batch`, `/me/provider-keys/…` | 403 `admin-analysis-not-allowed` | 403 `admin-analysis-not-allowed` |
| Duyuruyu okuma | `GET /announcement` | ✓ | ✓ (oturum açmış herkes) |

Hedefin rolü `UPDATE` ifadesinin içinde de denetlenir: rol istek sürerken
değişirse işlem yapılmaz ve yeni role uygun 403 döner.

SOC taleplerini karara bağlayacak ve duyuru yazacak en az bir `manager`
gerekir (MFA zorunluyken MFA'sı açık olmalıdır). Yeni kurulumda `system`,
kayıtlı bir hesabı `admin` yapar.

`DELETE /cache` için admin API key (`X-Admin-API-Key`) yolu değişmedi.
Kimse kendi hesabına işlem yapamaz (403 `self-action-forbidden`). Seviye
arayüzde yalnızca neyin gösterileceğini belirler; yetkiyi sunucu denetler.

**CSRF.** Yönetim uçları yalnızca `Authorization: Bearer` başlığını kabul eder,
`X-CSRF-Token` istemez: tarayıcı bu başlığı siteler arası isteğe kendiliğinden
eklemez, yalnızca cookie taşıyan istek 401 alır.

## Yönetici kullanıcı yönetimi — `/admin/users`

Tüm yollar `{api_prefix}/admin/users` altında; yalnızca `admin` rolündeki
kullanıcı JWT'si (`Authorization: Bearer`). Kullanıcı auth'u kapalıysa 404,
token yoksa 401 `authentication-required`, admin değilse 403
`authentication-forbidden`.

`AdminUser`:
```json
{ "id": 7, "username": "ayse", "email": "ayse@example.com", "role": "user",
  "email_verified": true, "is_active": true, "requested_role": "analyst" | null,
  "created_at": "2026-10-31T01:57:04Z", "mfa_enabled": false,
  "last_login_at": "2026-12-26T14:05:00Z" | null }
```
`last_login_at` yalnızca tamamlanan girişte yazılır (MFA açıksa ikinci adımdan
sonra); başarısız giriş, token yenileme ve parola değişikliği onu değiştirmez.
MFA secret'ı ve kurtarma kodları hakkında hiçbir bilgi dönmez.
Env tabanlı başlangıç (bootstrap) admin listede yer almaz.

| Uç nokta | İstek | Yanıt |
|----------|-------|-------|
| `GET /admin/users` | — | **200** `{ "users": AdminUser[] }` |
| `POST /admin/users/{id}/role` | `{ "role": "user" \| "analyst" \| "admin" }` | **200** `AdminUser` (`admin` yapma dahil, bekleyen talep kapanır) |
| `POST /admin/users/{id}/role-request` | `{ "decision": "approve" \| "reject" }` | **200** `AdminUser` |
| `POST /admin/users/{id}/status` | `{ "is_active": bool, "reason"?: str }` | **200** `AdminUser` |
| `POST /admin/users/{id}/sessions/revoke` | — | **200** `{ "revoked": true, "id": 7 }` |
| `POST /admin/users/{id}/password-reset` | — | **202** `{ "status": "accepted", "id": 7 }` |
| `POST /admin/users/{id}/mfa/reset` | — | **200** `{ "mfa_reset": true, "id": 7, "email_delivery": "configured" \| "not_configured" }` |
| `DELETE /admin/users/{id}?release_username=false` (yalnızca `system`) | — | **200** `{ "deleted": true, "id": 7 }` |
| `GET /admin/audit?limit=50&offset=0` | — | **200** `{ "entries": [...], "total", "limit", "offset" }` (en yeni önce; `limit` 1–200) |

**Durum nedeni (`reason`).** İsteğe bağlı, en fazla 120 karakter, tek satır
(aksi 422); boş metin yok sayılır. Denetim kaydının `detail` alanına
`active->inactive; reason=…` biçiminde yazılır. Serbest metindir: arayüz,
kişisel veri yazılmaması için uyarmalıdır.

**Oturumları kapatma.** Hesabın bütün access ve refresh token'ları hemen
geçersiz olur; hesap yeniden giriş yapabilir.

**Parola sıfırlama.** "Parolamı unuttum" ile aynı e-postayı hesabın kayıtlı
adresine gönderir. Kod yanıtta, logda ve denetim kaydında yer almaz. Mevcut
parola ve oturumlar, kullanıcı kodu kullanana kadar geçerli kalır.
- 409 `password-reset-not-allowed` — hesap pasif veya e-postası doğrulanmamış
  (`detail` hangisi olduğunu söyler); e-posta gönderilmez.
- 429 + `Retry-After` — bu hesaba son 60 sn içinde kod gönderildi veya günlük
  10 kod hakkı doldu ("Parolamı unuttum" ile ortak).
- 503 `email-not-configured` — e-posta gönderimi yapılandırılmamış.

**MFA sıfırlama.** Secret ve kurtarma kodları silinir, tüm oturumlar kapanır.
Hesap sahibine kod içermeyen bir bilgilendirme e-postası gider; `email_delivery`
`"not_configured"` ise gitmemiştir ve arayüz bunu söylemelidir. Etkin MFA yoksa
409 `mfa-state`.

`GET /admin/audit` filtreleri (isteğe bağlı, birlikte uygulanır; `total`
süzülmüş toplamdır):

- `action` — tekrarlanabilir (`?action=role&action=status`); bilinmeyen değer 422.
- `account_id` — hedefi **veya** yapanı bu hesap olan kayıtlar.
- `since` (dahil) ve `until` (hariç) — UTC, `Z` ile biten ISO-8601
  (`2026-12-25T21:00:00Z`, kesirli saniye olabilir). Bozuk veya başka
  dilimdeki tarih ve `since >= until` 422 döner. Yerel gün sınırlarını istemci
  UTC'ye çevirir.

Silme: yalnızca `system` (manager 403 `system-admin-required`; kontrol
`DELETE` ifadesinin içinde). Kodlar, provider key'leri ve
MFA kayıtları da silinir; oturumlar sona erer; kullanıcı adı 24 saat ayrılır
(başkası hemen aynı adla kayıt olup hesabı taklit edemez).
İsteğe bağlı `release_username` sorgu parametresi (`true` | `false`, varsayılan
`false`, geçersiz değer 422) `true` ise ad beklemeden açılır ve denetim kaydının
`detail` alanına `username_released=true` eklenir. Aynı adla açılan hesap yeni
bir `id` alır; eski hesabın oturumlarına, raporlarına, önbelleğine ve
key'lerine erişemez.

**`manager` görünümü.** `manager` yalnızca şu kayıtları görür; diğerleri ne
`entries` ne de `total` içinde yer alır, hiçbir filtre (`account_id` dahil)
onları ele vermez:

- `user` / `analyst` hesaplarında yapılan işlemler: `role`, `role-request`,
  `status`, `delete`, `sessions-revoke`, `password-reset-email`, `mfa-reset`.
- Bu hesapların kendi işlemleri: `role-request-submitted`,
  `account-self-delete`, `mfa-enable`, `mfa-disable`, `mfa-throttled`,
  `provider-key-duplicate`. İşlemi yapana göre karar verilir; yapan admin veya
  env yöneticisiyse ya da belirlenemiyorsa kayıt gizlidir.
- `announcement-set`, `announcement-clear` ve `announcement-delete`.

Şu an admin olan veya admin iken silinen hesabın bütün kayıtları gizlidir.
Rolü geri alınmış bir hesabın admin olduğu döneme ait kayıtları ile admin
yapma / geri alma kayıtları da gizli kalır; önceki ve sonraki kayıtları görünür.
`registration`, `cache-clear`, `audit-export` ve ileride eklenecek yeni işlem
türleri de gizlidir. Kayıt `id`'leri ortak sayaçtan gelir: aradaki
boşluklar başka kayıtların varlığını gösterir, içeriğini göstermez.

Denetim kaydı satırı: `{ "id", "at", "actor", "actor_account_id" (bootstrap için
null), "target_id", "target_username", "target_exists", "action", "detail" }`.
`target_username` olay anındaki addır; adı saklanmamış eski kayıtlarda mevcut
hesabın adı, hesap da yoksa null (hesabı hedeflemeyen kayıtlarda da null). `target_exists` hesabın hâlâ var olduğunu söyler. `action`: `role` (`user->analyst`),
`role-request` (`approve: user->analyst` | `reject`), `status`
(`active->inactive`, varsa `; reason=…`), `delete` (`username=… role=…`, varsa ` username_released=true`), `mfa-enable`,
`mfa-disable`, `sessions-revoke`, `password-reset-email`, `mfa-reset`,
`registration` (`open->closed`), `announcement-set` (`level=… until=…`, metin
yazılmaz), `announcement-clear`, `announcement-delete` (`id=…`), `cache-clear` ve `audit-export`
(`rows=… total=…`). Değişiklikle aynı transaction'da yazılır; reddedilen değişiklik
yazılmaz. Tek istisna `cache-clear`: önbellek veritabanında olmadığı için kayıt
temizlemeden hemen önce yazılır, yazılamazsa önbellek temizlenmez (503). Ayrıca kullanıcının kendi eylemleri: `role-request-submitted`
(`user->analyst`) ve `provider-key-duplicate` (detay yalnızca provider id'si;
başka hesaba kayıtlı bir key kaydedilmek istendi, reddedildi),
`account-self-delete` (`role=…`; silmeyle aynı transaction'da) ve
`mfa-throttled`. E-posta,
parola, kod, key veya secret içermez.

Hatalar:
- 403 `mfa-required` — yönetici MFA zorunlu ve oturum MFA'dan geçmedi.
- 403 `self-action-forbidden` — yönetici kendi hesabını değiştiremez.
- 403 `admin-protected` — admin hesaplarını değiştirmek ve `admin` rolünü vermek yalnızca bootstrap admin'e açık.
- 403 `system-admin-required` — işlem yalnızca `system` yöneticiye açık.
- 403 `manager-admin-required` — işlem yalnızca `manager` yöneticiye açık (`system`, `user` / `analyst` hesabını yönetemez).
- 403 `authentication-forbidden` — işlemi yapan yönetici, istek sürerken rolünü kaybetti veya pasifleştirildi.
- 404 `http-404` — kullanıcı bulunamadı. 409 `no-pending-request` — bekleyen talep yok. 422 — geçersiz gövde veya `id`.

Rol ve durum değişiklikleri mevcut oturumlara **hemen** yansır (her istek
hesabın güncel rolünü okur); pasifleştirilen hesabın oturumları ve girişi 401 alır.

## Sistem yönetimi (yalnızca `system`)

### `GET /admin/system`
Salt okunur; dış servise istek atmaz. Anahtar, dosya yolu, IOC, e-posta veya
env değeri dönmez.
```json
{ "version": "2.0.0", "uptime_seconds": 5400, "schema_version": 12,
  "database_size_bytes": 110592,
  "providers": [ { "name": "VirusTotal", "configured": true } ],
  "ai_enabled": true, "email_delivery": "configured" | "not_configured",
  "admin_mfa_required": true,
  "registration": { "enabled": true, "locked_by_server": false },
  "cache": { "entries": 12, "hits": null, "misses": null, "size_bytes": 34816, "ttl_hours": 24.0 },
  "accounts_by_role": { "user": 5, "analyst": 2, "admin": 1 } }
```
`accounts_by_role` veritabanındaki hesapları sayar (bootstrap admin hariç).
`ai_enabled` (burada ve `GET /providers`'ta) panel anahtarı kapalıyken de `false` olur.

### `GET /admin/ai`
Groq'a istek atmaz; key'in hiçbir parçası dönmez.
```json
{ "key_configured": true, "enabled": true, "available": true, "model": "…",
  "last_call": { "result": "ok | rate_limited | key_rejected | unreachable | bad_answer", "at": "…Z" } | null,
  "today": { "comments": 4, "prompt_tokens": 9000, "completion_tokens": 2100, "total_tokens": 11100 },
  "limits": { "user_daily": 10, "server_daily": 40 }, "resets_at": "…T00:00:00Z" }
```
`enabled` panel anahtarıdır; `available` anahtar, key ve env ayarının birlikte sonucudur.
Token toplamı yalnızca düğmeyle istenen yorumları sayar; CLI kullanımı dahil değildir.

### `PUT /admin/settings/ai`
İstek: `{ "enabled"?: bool, "user_daily_limit"?: 1–100, "server_daily_limit"?: 1–1000 }`
→ **200** `GET /admin/ai` ile aynı gövde. Gönderilmeyen alan değişmez. Kullanıcı
limiti sunucu limitini aşamaz (422). Değişiklik `ai-settings` olarak denetim
kaydına yazılır (`enabled=on->off user=10->20`); bu kaydı yalnızca `system` görür.

### `PUT /admin/settings/registration`
İstek: `{ "enabled": bool }` → **200** `{ "enabled": bool, "locked_by_server": bool }`
- `enabled` ziyaretçinin gördüğü sonuçtur (env **ve** panel ayarı).
- `locked_by_server: true` ise kayıt env'de kapalıdır; açma denemesi **409**
  `registration-locked` döner. Arayüz düğmeyi devre dışı bırakmalıdır.
- Kapatmak yalnızca yeni kayıtları durdurur; bekleyen e-posta doğrulamaları ve
  yeni doğrulama kodu isteme çalışmaya devam eder.

### `GET /admin/audit/export`
`GET /admin/audit` ile aynı filtreler (`action`, `account_id`, `since`,
`until`; `limit` / `offset` yok). Yanıt `text/csv; charset=utf-8` (BOM'lu).
Sütunlar: `id, at, actor, actor_account_id, target_id, target_username,
target_exists, action, detail`.
- En fazla **10.000** satır; daha fazlası eşleşirse **en yeni** 10.000 kayıt gelir.
- `X-Audit-Export-Truncated`: `"true"` | `"false"` — liste kesildi mi.
- `X-Audit-Export-Total`: filtreyle eşleşen toplam kayıt sayısı.
- İki başlık da CORS'ta açıktır (`Access-Control-Expose-Headers`).
- İstek `Authorization` başlığı gerektirir; düz bağlantı çalışmaz, `fetch` + Blob kullanılmalıdır.
- Formül başlatabilecek hücrelerin (`=`, `+`, `-`, `@`, sekme, satır sonu) başına `'` eklenir.
- İndirme `audit-export` olarak kaydedilir; bu kayıt aynı dosyada yer almaz.

## Duyuru

Aynı anda en fazla bir **aktif** duyuru vardır. Yeni duyuru yayınlanınca önceki
silinmez, geçmişe geçer.

| Uç nokta | Yetki | İstek | Yanıt |
|----------|-------|-------|-------|
| `GET /announcement` | oturum açmış herkes | — | **200** `{ "announcement": Announcement \| null }` |
| `PUT /admin/announcement` | `manager` | `{ "message": str, "level": "info" \| "warning", "expires_at"?: str \| null }` | **200** `{ "announcement": Announcement }` |
| `DELETE /admin/announcement` | `manager` | — | **200** `{ "cleared": bool }` — yayından kaldırır, geçmişte kalır (`false`: aktif duyuru yoktu; süresi dolmuş duyuruda da `false`) |
| `GET /announcements` | oturum açmış herkes | — | **200** `{ "announcements": AnnouncementHistoryItem[], "unread_count": int \| null }` — en yeni 50 duyuru |
| `POST /announcements/read` | oturum açmış herkes | `{ "up_to_id": int }` | **200** `{ "unread_count": int \| null }` — bu duyuruya kadar hepsi okundu |
| `DELETE /admin/announcements/{id}` | `manager` | — | **200** `{ "deleted": true, "id": int }` — kalıcı siler (aktif olanı da); yoksa 404 |

`Announcement`:
```json
{ "message": "Bakım 22:00'de", "level": "warning",
  "expires_at": "2026-12-30T19:00:00Z" | null, "updated_at": "2026-12-29T12:00:00Z" }
```
- `message` 1–300 karakter **düz metindir** (satır sonu olabilir, diğer kontrol
  karakterleri 422). HTML olarak yorumlanmaz; arayüz metin olarak basmalıdır.
- `expires_at` UTC (`…Z`) ve gelecekte olmalıdır (aksi 422). Süresi dolan duyuru `null` döner.

`AnnouncementHistoryItem`:
```json
{ "id": 7, "message": "Bakım 22:00'de", "level": "warning",
  "published_at": "2026-12-29T12:00:00Z", "expires_at": "…Z" | null,
  "ended_at": "…Z" | null, "status": "active | expired | removed | replaced",
  "read": true | false | null }
```
- `ended_at` yalnızca `removed` ve `replaced` durumunda dolu; `expired` için `expires_at` geçerlidir.
- Okundu bilgisi hesaba aittir ve geri gitmez. Env tabanlı Sistem Yöneticisi'nin
  kayıtlı hesabı yoktur: `read` ve `unread_count` `null` olur, okundu ucu 200 döner.
- `unread_count` son 50 duyuruya bakar; kaldırılanları ve hesap açılmadan önce
  yayınlananları saymaz.
- Denetim kaydı: `announcement-set`, `announcement-clear`, `announcement-delete`
  (ayrıntı `id=7`). Duyuru metni kayda girmez.

## Yapay zekâ yorumu

Web analizi (`/enrich`, `/enrich/batch`) yapay zekâyı **kendiliğinden çağırmaz**;
`ai_analysis` her zaman kural tabanlı metindir (`source: "deterministic"`).
Bu, `X-API-Key` istemcileri için de geçerlidir: otomatik yorum almazlar ve yorum
ucunu kullanamazlar (401). CLI davranışı değişmedi.

| Uç nokta | Yetki | Yanıt |
|----------|-------|-------|
| `POST /reports/{report_id}/ai-comment` (gövde yok) | raporun sahibi (`user` / `analyst`) | **200** `{ "report_id", "ai_analysis", "reused": bool, "saved": bool, "quota": Quota }` |
| `GET /me/ai-quota` | `user` / `analyst` | **200** `{ "available": bool, "quota": Quota }` |

`Quota`: `{ "limit": 10, "used": 1, "remaining": 9, "resets_at": "…T00:00:00Z" }`

**Frontend için:** yorum, kayıtlı bir JSON raporu ister. Rapor, düğmeye
basılınca değil **analiz isteğinin kendisinde** `save_report_format: "json"` ile
kaydedilmelidir; yanıttaki `report_id` düğmede kullanılır. Yorum almak için
`/enrich` **yeniden çağrılmamalıdır**: provider kotası harcayabilir ve farklı
bir skor üretebilir.

- Yorum yalnızca rapordaki veriden yazılır. Provider'lara istek atılmaz; skor,
  seviye ve gerekçeler değişmez, rapordaki yalnızca `ai_analysis` güncellenir.
  Raporun saklama süresi uzamaz.
- `ai_analysis`, raporun sahibinin rolüne göre biçimlenir (`user` SOC alanlarını görmez).
- Kayıtlı yorum varsa o döner (`reused: true`); hak ve token harcanmaz, yapay
  zekâ kapalıyken de çalışır. `saved: false`: yorum üretildi ama rapora yazılamadı.
- Aynı rapor için aynı anda gelen istekler tek çağrıyı bekler. Bekleme üst
  sınırı dolarsa 409 `ai-in-progress` döner (`Retry-After`).
- Haklar UTC gününe göredir (varsayılan: kullanıcı 10, sunucu 40). Hak çağrıdan
  önce ayrılır. Groq iş yapmadıysa (limiti dolu, key geçersiz, ulaşılamadı,
  istek gönderilmeden oluşan hata) ayrıldığı güne geri verilir. Groq HTTP 200 ile
  yanıt verdiyse, yanıt kullanılamasa bile hak **harcanmış sayılır**.

Hatalarda rapordaki kural tabanlı yorum yerinde kalır ve gövdede `quota` bulunur:

| HTTP | `<kod>` | Anlamı |
|------|---------|--------|
| 429 | `ai-user-limit` | Kullanıcının günlük hakkı doldu (`Retry-After`: gece yarısı UTC). |
| 429 | `ai-server-limit` | Sunucunun günlük hakkı doldu; kullanıcınınki azalmaz. |
| 503 | `ai-disabled` | Yapay zekâ kapalı veya yapılandırılmamış. |
| 503 | `ai-provider-rate-limited` | Groq'un limiti dolu (Groq bildirirse `Retry-After`). |
| 503 | `ai-key-invalid` | Groq sunucunun key'ini kabul etmedi. |
| 503 | `ai-unreachable` | Groq'a ulaşılamadı (bağlantı, zaman aşımı, 5xx). |
| 502 | `ai-answer-invalid` | Groq'un yanıtı kullanılamadı. Groq yanıt verdiyse **bir hak kullanılmıştır**; `detail` bunu söyler, `quota` güncel kalan hakkı gösterir. İstek Groq'un sınırından büyükse (HTTP 413) hak azalmaz ve `detail` yeniden denemenin işe yaramayacağını söyler. |
| 409 | `ai-in-progress` | Bu rapor için yorum hazırlanıyor. |
| 409 | `ai-report-format` | Rapor markdown; yorum yalnızca JSON rapora eklenir. |
| 409 | `ai-insufficient-data` | Raporda yorumlanacak provider verisi yok. |

Bu tablo dışında: 404 (rapor yok veya başkasının), 403 `admin-analysis-not-allowed`,
429 `rate-limit` (istemci başına ve hesap başına dakikada 5 istek; kayıtlı yorumu
yeniden okumak da sayılır ama günlük hak harcamaz).

## Kullanıcının kendi provider API key'leri — `/me/provider-keys`

Oturum açmış **kayıtlı** hesap yalnızca kendi key'lerini yönetir. `admin`
rolündeki hesap key kaydedemez ve doğrulayamaz (403
`admin-analysis-not-allowed`); kayıtlı key'leri silinmez, onları listeleyebilir
ve silebilir, rolü `user` / `analyst`'e dönünce yeniden kullanabilir. Doğrulama
sürerken hesap admin yapılırsa sonuç yazılmaz.
Env tabanlı başlangıç yöneticisi listeleme ve silmede 403
`stored-account-required`, kaydetme ve doğrulamada 403
`admin-analysis-not-allowed` alır; token
yoksa (veya yalnızca `X-API-Key` varsa) 401. Kullanıcı auth'u kapalıysa 404.

`ProviderKey`:
```json
{ "provider": "virustotal", "name": "VirusTotal",
  "status": "not_configured | saved_unverified | verified | invalid | permission_denied | rate_limited | provider_unreachable | unexpected_error",
  "last4": "cdef" | null, "updated_at": "2026-10-31T10:00:00Z" | null,
  "checked_at": "2026-10-31T10:05:00Z" | null, "server_key_configured": true }
```
`provider` ∈ `virustotal, abuseipdb, shodan, otx, crowdsec, zerobounce`.
Ham key **hiçbir yanıtta dönmez**; `last4` yalnızca 16+ karakterli key'lerde dolu.

| Uç nokta | İstek | Yanıt |
|----------|-------|-------|
| `GET /me/provider-keys` | — | **200** `{ "encryption_configured": bool, "keys": ProviderKey[6] }` |
| `POST /me/provider-keys/{provider}` | `{ "api_key": str }` (8–256, boşluksuz ASCII) | **200** `ProviderKey` (`verified`) — key önce provider'da denenir |
| `POST /me/provider-keys/{provider}/check` | — | **200** `ProviderKey` (gerçek provider sonucu) |
| `DELETE /me/provider-keys/{provider}` | — | **200** `ProviderKey` (`not_configured`) |

Hatalar: 422 (biçim / bilinmeyen provider), 403 `admin-analysis-not-allowed`
(kaydetme ve `/check`; admin rolü), 403 `stored-account-required` (listeleme ve
silme; env başlangıç yöneticisi), 409 `provider-key-in-use` (key başka bir hesapta
kayıtlı — yalnızca kaydetmede), 409 `provider-key-not-configured` (kayıtlı key
yokken doğrulama), 503 `authentication-unavailable` (şifreleme anahtarı
yapılandırılmamış — key kaydedilmez), 429 `rate-limit` (aşağıya bakın).
Kaydetmeye özgü: 422 `provider-key-invalid`, 422
`provider-key-permission-denied`, 503 `provider-key-rate-limited`, 503
`provider-unreachable`, 502 `provider-error`, 409 `provider-key-changed`.
Kaydetmede ve `/check`'te: 503 `provider-key-check-busy`. Hata yanıtları key'in
hiçbir parçasını (son 4 karakter dahil) içermez.

**Hız sınırı.** İki sınır vardır; ikisinin değeri de
`IOC_WEB_PROVIDER_KEY_RATE_LIMIT_PER_MIN` (varsayılan dakikada 10):

- **istemci başına:** `/me/provider-keys` altındaki her `POST` ve `DELETE`;
- **hesap başına:** provider'a gerçekten gönderilecek her deneme (kaydetme ve
  `/check` birlikte sayılır). Yeniden kullanılan sonuçlar ve
  `provider-key-in-use` sayılmaz.

Aşıldığında 429 `rate-limit` ve `Retry-After` döner.

**Bir key yalnızca tek hesapta.** Kaydedilen her key'in, şifreleme
anahtarından türetilmiş anahtarla hesaplanan tek yönlü bir HMAC parmak izi
saklanır; aynı provider için aynı parmak izi ikinci bir hesapta kaydedilemez
(veritabanında benzersiz indeks, atomik). Yanıt **409** `provider-key-in-use`
olur; diğer hesap hiçbir yanıtta adlandırılmaz, deneme denetim kaydına
`provider-key-duplicate` olarak yazılır. Aynı hesabın kendi key'ini yeniden
kaydetmesi engellenmez. Bu kuraldan önce iki hesapta kayıtlı olan key'ler
açılışta parmak izi alamaz ve iki hesapta da çalışmaya devam eder (logda
yalnızca sayı uyarısı).

**Kaydetme önce dener.** Yalnızca provider'ın kabul ettiği key saklanır ve
doğrudan `verified` olur. Diğer bütün sonuçlarda hiçbir şey yazılmaz; önceden
kayıtlı key ve durumu olduğu gibi kalır. `saved_unverified` durumu yalnızca bu
kuraldan önce kaydedilmiş key'lerde görülür; onlar `/check` ile doğrulanır.

Deneme provider'a tek bir zararsız istektir ve hiçbir provider'da otomatik
tekrarlanmaz: `8.8.8.8` sorgusu; ZeroBounce için kredi harcamayan sandbox
adresi `valid@example.com`; OTX için `GET /users/me` (OTX'in IP sorgusu key'siz
de yanıt verdiği için key'i kanıtlamaz). Deneme, isim çözümleme dahil en fazla
15 saniye sürer; süre dolunca `provider-unreachable` döner ve arkada geç biten
deneme hiçbir şey kaydetmez.

**5 dakika kuralı.** Son 5 dakikada `verified` olmuş aynı key için `/check` ve
yeniden kaydetme provider'a istek atmaz, kayıtlı sonucu döndürür. Kaydetmenin
hemen ardından `/check` çağırmak bu yüzden kota harcamaz.

`/check` sonucu yalnızca denenen key hâlâ kayıtlıysa yazılır; key bu sırada
değiştiyse sonuç atılır ve güncel kayıt döner (silindiyse 409
`provider-key-not-configured`). Provider'ın 5xx veya beklenmeyen yanıtı
`unexpected_error`, yanıt alınamaması `provider_unreachable` olur. Logda
yalnızca provider, süre ve hatanın türü yer alır (`timeout`, `dns`, `tls`,
`proxy`, `connection`, `http_<kod>`, `invalid_response`, `monthly_quota`,
`own_rate_limit`); key, URL ve yanıt gövdesi yazılmaz.

`verified` yalnızca bu denemeden gelir. Daha
önce `verified` olan bir key, geçici bir sonuçta (`rate_limited`,
`provider_unreachable`, `unexpected_error`) `verified` kalır; yalnızca
provider'ın reddi (`invalid`, `permission_denied`) bu durumu kaldırır.

**Analizde kullanım (sıkı mod).** Oturum açmış bir `user` veya
`analyst` analizi **yalnızca kendi doğrulanmış (`verified`) key'leriyle** yapar.
Sunucu (`.env`) key'i yedek değildir: key'i olmayan provider o analizde
sorgulanmaz. Kaydedilmiş ama doğrulanmamış, doğrulaması başarısız olmuş veya
çözülemeyen key'ler kullanılmaz.

- Hiç doğrulanmış key yoksa `/enrich` ve `/enrich/batch` **403**
  `provider-key-required` döner. Kontrol rota çalışmadan önce yapılır: IOC
  kotasından birim düşülmez, hiçbir provider çağrılmaz.
- `admin` rolündeki oturum (iki seviye de) her durumda **403**
  `admin-analysis-not-allowed` alır; kota düşülmez, provider çağrılmaz.
- Rol, istek kabul edilirken okunur. Hesap bir analiz (toplu analiz dahil)
  sürerken admin yapılırsa başlamış istek tamamlanabilir ve sonucu döner;
  sonraki her analiz isteği 403 alır.
- Doğrulanmış key'ler var ama hiçbiri bu IOC türünü desteklemiyorsa (örneğin
  yalnızca ZeroBounce key'i olan bir kullanıcının IP analizi) **422** `validation` döner; mesaj, türü
  destekleyen provider'ları sayar. Toplu analizde bu, ilgili öğenin
  `errors[]` kaydında `error_type: "validation_error"` olarak görünür.
- Şifreleme anahtarı yapılandırılmamışsa veya key'ler okunamıyorsa **503**
  `authentication-unavailable`.
- API key ile gelen sunucudan sunucuya istemciler sunucu key'lerini kullanır.

Kendi key'iyle yapılan analizler yalnızca o kullanıcının cache'inde tutulur;
paylaşılan cache'ten sonuç almaz, paylaşılan cache'e yazmaz. Provider hız
sınırları ve HTTP 429 duraklamaları key başınadır: bir kullanıcının kotası
başka bir kullanıcıyı etkilemez (bkz.
[Rate Limiter](../features/rate-limiter.md)). Key'ler AES-256-GCM ile
şifrelenir (`IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY`).

## Provider kullanımı

Kullanıcının kendi key'iyle **gerçekten gönderilen** istekler hesap ve provider
başına sayılır: analizler, otomatik tekrarlar ve kaydedilmiş key'in doğrulama
istekleri. Önbellekten gelen sonuç ve hiç gönderilemeyen istek sayılmaz.

| Uç nokta | Yetki | Yanıt |
|----------|-------|-------|
| `GET /me/provider-usage` | kayıtlı hesap | **200** `{ "providers": ProviderUsage[6] }` — dış istek atmaz |
| `POST /me/provider-usage/{provider}/refresh` | `user` / `analyst`; yalnızca `virustotal`, `zerobounce` (diğerleri 422) | **200** `ProviderUsage` + `{ "refreshed": bool, "next_refresh_at": "…Z" \| null }` |
| `GET /admin/users/{id}/usage` | `manager` | **200** `{ "id", "day", "providers": [{ "provider", "requests_today", "requests_this_month" }], "ai_comments_today" }` |

`ProviderUsage`:
```json
{ "provider": "virustotal", "name": "VirusTotal", "key_configured": true,
  "used": 42, "limit": 500, "remaining": 458, "period": "day | month | credits",
  "resets_at": "…Z" | null, "source": "provider | counted" | null,
  "measured_at": "…Z" | null, "requests_today": 12 }
```
Bilinmeyen değer 0 değil `null` olur. `source: "counted"` bizim sayacımızdır:
key'in başka yerde harcadığı istekleri görmez. `measured_at` yalnızca
`source: "provider"` iken dolu.

| Provider | Kaynak |
|----------|--------|
| AbuseIPDB | Analiz yanıtındaki `X-RateLimit-*` başlıkları (ek istek yok). `X-RateLimit-Reset` yoksa sonraki 00:00 UTC. Ölçüm yoksa veya süresi dolduysa sayaç, sınır `null`. |
| VirusTotal | Yenileme ucunun okuduğu günlük kota, yalnızca okunduğu UTC günü boyunca; yoksa sayaç / 500. Okumadan sonra gönderilen her istek `used` değerini artırır, `remaining` değerini azaltır (0'ın altına inmez); `source` `provider` kalır, `measured_at` son okumanın zamanıdır. Yeni okuma gerçek değeri üstüne yazar. |
| ZeroBounce | Yenileme ucunun okuduğu kalan kredi; `used`, `limit`, `resets_at` `null`. Hiç okunmadıysa `remaining` ve `source` da `null`. |
| CrowdSec | Yalnızca sayaç, ayda 120. Ayın UTC takvim ayı olduğu **varsayımdır**. |
| Shodan, OTX | Yalnızca bugünkü sayı; `limit` ve `remaining` `null`. |

**Yenileme.** Son deneme (başarısız olanlar dahil) 10 dakikadan yeniyse dışarı
istek atılmaz: `refreshed: false` ve kayıtlı değer döner. VirusTotal okunamazsa
veya dakikalık sınırda sıra yoksa beklenmez, sayaç gösterilir. Hatalar: 409
`provider-key-not-configured`, 422 `provider-key-invalid` (ZeroBounce key'i
geçersiz sayıyor; kayıtlı key'in durumu değişmez), 503 `provider-unreachable`
(yalnızca ZeroBounce), 403 `admin-analysis-not-allowed`.

- Key silinince veya farklı bir key kaydedilince eski kullanım bilgisi silinir;
  aynı key yeniden kaydedilirse kalır. Eski key'le süren analiz yeni key'e yazmaz.
- Kaydedilmeyen (reddedilen) key'in denemesi hiçbir key'e sayılmaz.
- Yönetici görünümünde IOC, key veya key'in son 4 karakteri yoktur; `admin`
  hesapları için 403 `admin-protected`.
- Günlük sayılar 62 gün saklanır.
