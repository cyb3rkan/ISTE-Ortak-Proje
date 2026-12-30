# IOC Enricher

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![License](https://img.shields.io/badge/License-MIT-green)

[English summary](README.en.md)

Şüpheli bir IP adresi, alan adı, URL, dosya hash'i veya e-posta adresini (IOC)
altı tehdit istihbaratı kaynağına aynı anda sorar, yanıtları 0–100 arası tek bir
risk skorunda birleştirir ve skorun nedenini gösterir.

Bir güvenlik analisti bu kontrolü normalde birkaç siteyi tek tek açarak yapar.
IOC Enricher aynı işi tek ekrandan veya tek komutla yapar ve **hangi kaynağın
yanıt vermediğini de söyler**: eksik veri "temiz" diye gösterilmez.

<!--
EKRAN GÖRÜNTÜLERİ: dosyalar docs/images/ altına şu adlarla eklenince aşağıdaki
satırları bu yorumun dışına taşıyın. Görüntülerde gerçek key, e-posta adresi
veya soruşturma verisi olmamalı.

  docs/images/analiz.png          tek IOC analizi ve risk skoru
  docs/images/toplu-analiz.png    toplu analiz tablosu
  docs/images/api-keylerim.png    API Key'lerim ve kullanım çubukları
  docs/images/yonetim.png         yönetici paneli

![Tek IOC analizi](docs/images/analiz.png)
![Toplu analiz](docs/images/toplu-analiz.png)
![API Key'lerim](docs/images/api-keylerim.png)
![Yönetici paneli](docs/images/yonetim.png)
-->

## Özellikler

- **Açıklanabilir risk skoru.** Skor kurallarla hesaplanır; aynı veri aynı
  sonucu verir. Raporda her kaynağın katkısı, gerekçeler ve kanıtın tam mı eksik
  mi olduğu görünür.
- **Tekli ve toplu analiz.** Tek seferde en fazla 50 IOC. Metin veya log
  yapıştırıldığında IOC'ler otomatik ayıklanır, `hxxp://` ve `[.]` gibi
  yazımlar düzeltilir.
- **Kendi key'ini kullanma.** Web kullanıcısı kendi provider key'lerini ekler.
  Key'ler şifreli saklanır ve yalnızca o kullanıcının analizlerinde kullanılır.
- **Kullanım çubukları.** Kota bilgisi olan kaynaklarda kullanılan ve kalan hak
  görünür; büyük bir toplu analizden önce uyarı verilir.
- **Düğmeyle yapay zekâ yorumu.** İstenirse kayıtlı rapordan Türkçe bir yorum
  yazılır (Groq). Yorum skoru değiştiremez.
- **Role göre rapor.** Normal kullanıcı sade, SOC analisti teknik raporu görür.
- **Yönetim.** Hesap ve rol yönetimi, duyurular, denetim kaydı, iki aşamalı
  doğrulama.
- **MITRE ATT&CK eşlemesi** ve JSON, Markdown, CSV gibi dışa aktarma seçenekleri.
- **Komut satırı ve Python API.** Web arayüzü olmadan da kullanılabilir.

## Mimari

```mermaid
flowchart LR
    B[Tarayıcı<br/>React + Vite] -->|/api/v1| A[FastAPI backend]
    C[CLI / Python API] --> E
    A --> E[Zenginleştirme motoru]
    E --> P[6 provider<br/>aynı anda sorgulanır]
    E --> S[Risk skoru + MITRE eşlemesi]
    A -.->|yalnızca düğmeyle| G[Groq]
    A --> D[(SQLite<br/>hesaplar)]
    A -.->|Docker kurulumunda| R[(Redis)]
```

| Katman | Teknoloji |
|--------|-----------|
| Backend | Python 3.11+, FastAPI, Pydantic v2, SQLite, isteğe bağlı Redis |
| Arayüz | React 18, TypeScript, Vite, Tailwind CSS |
| Güvenlik | JWT, httpOnly cookie, CSRF koruması, Argon2, AES-256-GCM, TOTP |
| Dağıtım ve test | Docker Compose, GitHub Actions, pytest, Vitest, Playwright |

Ayrıntılar: [Mimari](docs/tr/architecture/overview.md).

## Hızlı kurulum

| Yol | Ne sağlar | Ne gerekir |
|-----|-----------|------------|
| [A. Komut satırı](#a-komut-satırı) | Terminalden analiz | Python, en az bir provider key'i |
| [B. Girişsiz yerel demo](#b-girişsiz-yerel-demo) | Arayüze hızlı bakış, hesapsız analiz | A + Node.js 24 |
| [C. Hesaplı yerel kurulum](#c-hesaplı-yerel-kurulum) | Kayıt, kendi key'in, analiz | A + Node.js 24 + yerel posta kutusu |
| [D. Docker](#d-docker) | Bütün sistem tek komutla | Docker Desktop |

Önce projeyi indirin ve kurun (hepsi depo kökünden):

```bash
git clone https://github.com/cyb3rkan/ISTE-Ortak-Proje.git
cd ISTE-Ortak-Proje

python -m venv .venv
.venv\Scripts\activate           # Windows
source .venv/bin/activate        # Linux / macOS

python -m pip install -r requirements.txt
python -m pip install --no-deps -e .

cp .env.example .env             # .env asla commit'lenmez
```

`.env.example` her değerin zorunlu mu isteğe bağlı mı olduğunu ve gizli
değerlerin nasıl üretileceğini satırın üstünde yazar.

### A. Komut satırı

`.env` dosyasının sonundaki provider key'lerinden elinizde olanları doldurun.

```bash
python -m ioc_enricher --status              # hangi key'ler tanımlı
python -m ioc_enricher --ioc 203.0.113.7     # türü otomatik algılar
python -m ioc_enricher --file example_iocs.txt --save markdown
```

Hiç key yoksa komutlar çalışır ama sonuç `insufficient data` olur. Bütün
seçenekler: [CLI kullanımı](docs/tr/cli/usage.md).

### B. Girişsiz yerel demo

Hesap açmadan arayüzü denemek içindir ve **yalnızca kendi bilgisayarınızda**
kullanılmalıdır. Analizler `.env` dosyasındaki sunucu key'leriyle yapılır. Hesap,
yönetim ve yapay zekâ yorumu özellikleri bu modda çalışmaz.

1. `.env` içinde şu değerleri değiştirin:

   ```bash
   IOC_WEB_USER_AUTH_ENABLED=false
   IOC_WEB_DEBUG=true
   IOC_WEB_DEV_ALLOW_UNAUTHENTICATED=true
   ```

2. `cp frontend/.env.example frontend/.env.local` komutunu çalıştırıp dosyada
   `VITE_AUTH_MODE=disabled` yapın.
3. [Backend ve arayüzü başlatın](#backend-ve-arayüzü-başlatma).

### C. Hesaplı yerel kurulum

Yeni hesap, e-postayla gelen 8 haneli kodla doğrulanır. **Kodu göndermek için bir
SMTP sunucusu şarttır**; doğrulamayı atlayan bir ayar yoktur. Yerel denemede
gerçek posta hesabı gerekmez: [Mailpit](https://github.com/axllent/mailpit),
gönderilen e-postaları bilgisayarınızda gösteren bir test posta kutusudur.

1. Mailpit'i başlatın. Docker yoksa Mailpit'in tek dosyalık sürümünü de
   çalıştırabilirsiniz; aynı portları kullanır.

   ```bash
   docker run -d --name ioc-mailpit -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025 axllent/mailpit
   ```

2. İki gizli değer üretin:

   ```bash
   # IOC_WEB_JWT_SECRET_KEY için
   python -c "import secrets; print(secrets.token_hex(32))"
   # IOC_WEB_PROVIDER_KEY_ENCRYPTION_KEY için
   python -c "from ioc_enricher.web.api.security.provider_key_vault import generate_key; print(generate_key())"
   ```

   İkinci komut önce bir uyarı satırı yazabilir; anahtar en son satırdır.

3. Bu iki değeri `.env` dosyasına yazın ve şu satırları değiştirin:

   ```bash
   IOC_WEB_REGISTRATION_ENABLED=true
   IOC_WEB_SMTP_HOST=127.0.0.1
   IOC_WEB_SMTP_PORT=1025
   IOC_WEB_SMTP_SECURITY=none
   IOC_WEB_SMTP_FROM=no-reply@ioc-enricher.test
   ```

   `IOC_WEB_REDIS_URL` boş kalmalıdır. Docker dışında `redis://redis:6379/0`
   yazılırsa giriş başarılı görünür ama sonraki istekler 401 döner.
4. `cp frontend/.env.example frontend/.env.local` komutunu çalıştırın; dosyayı
   değiştirmeniz gerekmez.
5. [Backend ve arayüzü başlatın](#backend-ve-arayüzü-başlatma), sonra
   [ilk analizi yapın](#ilk-analiz).

### Backend ve arayüzü başlatma

```bash
# 1. terminal (depo kökü, sanal ortam açık)
uvicorn ioc_enricher.web.api.app:app

# 2. terminal
cd frontend
npm ci
npm run dev
```

Adres: <http://127.0.0.1:5173>. `localhost` yerine bu adresi kullanın; oturum
cookie'leri backend ile aynı adı ister.

### İlk analiz

1. `/register` sayfasında hesap açın.
2. <http://127.0.0.1:8025> adresindeki Mailpit kutusundan 8 haneli kodu alıp
   doğrulama ekranına yazın ve giriş yapın.
3. **API Key'lerim** sayfasında en az bir key ekleyin. Key, kaydedilmeden önce
   provider'a gerçek bir istekle denenir. VirusTotal key'i tek başına IP, alan
   adı, URL ve hash analizine yeter.
4. **Analiz** sayfasında bir IOC girin. Denemek için EICAR test dosyasının
   hash'i: `44d88612fea8a8f36de82e1278abb02f`

### D. Docker

C bölümündeki 1–3. adımları uygulayın, yalnızca SMTP adresini değiştirin:

```bash
IOC_WEB_SMTP_HOST=host.docker.internal
```

```bash
docker compose --env-file .env -f docker/docker-compose.yml up -d --build
```

Adres: <http://localhost:3000>. Redis adresini Docker kurulumu kendisi verir.
`--env-file .env` gereklidir; yazılmazsa JWT anahtarı boş kalır ve giriş 503
döner. `host.docker.internal` Docker Desktop'ta (Windows, macOS) çalışır; bu
kurulum Linux'ta onu tanımlamaz, orada gerçek bir SMTP sunucusu gerekir. İnternete
açmadan önce [Docker belgesindeki](docker/README.md) güvenlik listesini
uygulayın.

### Yönetici hesabı (isteğe bağlı)

Yönetici ekranları için `.env` dosyasındaki `[YÖNETİCİ]` satırlarını doldurun:

```bash
python -m ioc_enricher.web.api.security.password   # parola özeti; tek tırnak içinde yazın
python -m ioc_enricher.web.api.security.totp       # iki aşamalı doğrulama sırrı
```

## Roller

| Rol | Ne yapar |
|-----|----------|
| **Normal kullanıcı** | Kendi key'leriyle analiz yapar, sade raporu görür. Her yeni hesap bu roldedir. |
| **SOC analisti** | Aynı analizleri teknik raporla görür. Kayıtta istenir, yönetici onaylar. |
| **Yönetici** (manager) | Kullanıcı ve analist hesaplarını yönetir, SOC taleplerini karara bağlar, duyuru yayımlar. |
| **Sistem yöneticisi** | `.env` ile tanımlanır. Yöneticileri atar; sistem durumu, kayıt, yapay zekâ ve önbellek ayarlarını yönetir. |

Yönetici rolleri analiz yapamaz. İlk yöneticiyi, kayıtlı bir hesabı yükselterek
sistem yöneticisi atar.

## Provider'lar ve ücretsiz kotaları

| Provider | IOC türleri | Ücretsiz kullanım |
|----------|-------------|-------------------|
| [VirusTotal](https://www.virustotal.com/gui/join-us) | IP, alan adı, URL, hash | [Dakikada 4, günde 500 istek](https://docs.virustotal.com/reference/public-vs-premium-api); ticari kullanım yasak |
| [AbuseIPDB](https://www.abuseipdb.com/register) | IP | [Günde 1.000 IP sorgusu](https://www.abuseipdb.com/pricing) |
| [Shodan](https://account.shodan.io/register) | IP, alan adı | [Her hesapta ücretsiz API planı var](https://help.shodan.io/the-basics/credit-types-explained); kapsamı sağlayıcıdan kontrol edin |
| [AlienVault OTX](https://otx.alienvault.com/api) | IP, alan adı, URL, hash | Ücretsiz key; güncel istek sınırını doğrulayamadık |
| [CrowdSec](https://app.crowdsec.net/) | IP | Ayda 120 istek |
| [ZeroBounce](https://www.zerobounce.net/free-email-verifier) | E-posta | [Ayda 100 doğrulama](https://www.zerobounce.net/services/email-validation); iş alan adıyla kayıt istenebilir |

Bağlantı verilen kotalar Aralık 2026'da resmî sayfalardan alındı; CrowdSec sayısı
uygulamanın kullandığı sınırdır. Sağlayıcılar kotaları değiştirebilir.

**Hangi key nerede kullanılır?**

- **Web kullanıcısı:** yalnızca kendi eklediği ve doğrulanan key'ler. Sunucunun
  key'leri yedek olarak kullanılmaz.
- **`.env` içindeki provider key'leri:** yalnızca komut satırı, `X-API-Key` ile
  bağlanan istemciler ve girişsiz yerel demo.
- **`GROQ_API_KEY`:** sunucu genelinde tek key. Boşsa yapay zekâ yorumu
  kapalıdır, kural tabanlı özet çalışır.

## Risk skoru

Skor 0–100 arasıdır ve dört seviyeye ayrılır: `LOW`, `MEDIUM`, `HIGH`,
`CRITICAL`. Kanıt eksikse rapor bunu ayrıca belirtir; bu durumda `LOW` "temiz"
değil, "yeterli kanıt yok" demektir.

Kaynakların ağırlıkları doğruluk regresyonundan sonra değişebilir. Güncel
kurallar [Risk puanlama](docs/tr/scoring/risk-scoring.md) belgesinde, yapılan
ölçümler ve sınırları [Doğruluk ölçümü](docs/tr/scoring/accuracy.md)
belgesindedir.

## Testler

```bash
python -m pytest tests ioc_enricher/tests -q     # backend

cd frontend
npm run test                                     # arayüz birim testleri
npm run e2e:install                              # bir kez: test tarayıcısı
npm run e2e                                      # tarayıcı testleri (sahte API)
```

Testler key gerektirmez ve provider'lara istek göndermez. GitHub Actions her
push'ta testleri, Docker derlemesini ve güvenlik taramalarını çalıştırır.
Ayrıntılar: [Test rehberi](docs/tr/development/testing.md).

## Sınırlar

- Sonuçlar provider verisi kadar iyidir. Yalnızca bu skora bakarak engelleme
  kararı vermeyin.
- SMTP olmadan yeni hesap doğrulanamaz ve parola sıfırlanamaz.
- IOC'ler sorgulanan provider'lara, yorum istendiğinde de Groq'a gönderilir.
  Gizli kalması gereken adresleri girmeyin.
- Yapay zekâ yorumu hatalı olabilir; kanıt yerine geçmez.
- Ücretsiz kotalar büyük toplu analizleri yavaşlatır veya eksik bırakır.
- Hesaplar tek bir SQLite dosyasındadır; birden fazla sunucuya dağıtım
  desteklenmez.
- Sunucuda analiz geçmişi ekranı ve OAuth / OIDC ile giriş yoktur.

## Belgeler

| Belge | İçerik |
|-------|--------|
| [Belge dizini](docs/README.md) | Bütün belgeler (Türkçe ve İngilizce) |
| [Web API](docs/en/web/api.md), [Kimlik doğrulama](docs/en/web/authentication.md) | Uç noktalar, sınırlar, ayarlar (İngilizce) |
| [Hesap API sözleşmesi](docs/tr/security/accounts-api-contract.md) | Kayıt, roller, key'ler, duyurular |
| [Docker](docker/README.md) | Dağıtım ve güvenlik listesi (İngilizce) |
| [Ağ sorunları](docs/tr/troubleshooting/network.md) | Proxy, sertifika, güvenlik duvarı |
| [Arayüz](frontend/README.md), [Python paketi](ioc_enricher/README.md) | Geliştirici notları (İngilizce) |
| [Katkı rehberi](docs/tr/development/contributing.md) | Geliştirme ve yeni provider ekleme |
| [Güvenlik politikası](SECURITY.md) | Açık bildirimi ve güvenlik modeli |

## Ekip

<!-- TODO: isimler, görevler ve GitHub hesapları ekip tarafından doldurulacak. -->

| İsim | Görev | GitHub |
|------|-------|--------|
| TODO | TODO | TODO |

Üniversite dersi için hazırlanmış bir grup projesidir. Soru ve öneriler için
GitHub'da issue açabilirsiniz; proje sahibi:
[GitHub](https://github.com/cyb3rkan),
[LinkedIn](https://www.linkedin.com/in/erkansahin23/).

## Lisans ve sorumluluk

[MIT lisansı](LICENSE). Araç yalnızca eğitim ve yetkili güvenlik çalışmaları
içindir; kullanımın yasalara uygunluğundan kullanıcı sorumludur. Provider adları
ve logoları sahiplerinin markalarıdır.
