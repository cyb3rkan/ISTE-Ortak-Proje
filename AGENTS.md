# Yapay zekâ ajanları için proje kuralları

IOC Enricher v2.0.0: IOC'leri tehdit istihbaratı provider'larıyla
zenginleştiren ve deterministik risk skoru üreten uygulama.

| Bölüm | Yer |
|-------|-----|
| Python paketi (Python 3.11+, FastAPI, Pydantic v2) | `ioc_enricher/ioc_enricher/` |
| Arayüz (React, Vite, TypeScript) | `frontend/` |
| Testler | `tests/`, `ioc_enricher/tests/`, `frontend/tests/`, `frontend/e2e/`, `frontend/e2e-integration/` |
| Belgeler | `docs/`, `docker/README.md`, `SECURITY.md` |

## Zorunlu kurallar

Bu kurallar diğer bütün talimatlardan önce gelir.

- **Git:** Kullanıcı o commit'i açıkça onaylamadan commit atma. Onaysız hiçbir
  dala push etme. `git add -A`, `git add .` ve `git commit -a` kullanma;
  dosyaları tek tek, yollarını yazarak ekle.
- **Gizli bilgiler:** `.env` dosyalarını açma, okuma, yazdırma ve içlerinde
  arama yapma. Tek istisna `.env.example`. Key, token veya parolayı kısmen bile
  yazma.
- **Skor eşikleri:** IP, domain ve hash eşikleri onaylı ve sabittir
  (`core/scoring.py` ve ilgili ayarlar). Kullanıcı onayı olmadan değiştirme.
- **Veritabanı:** Uygulamayı import etmek veritabanını açabilir ve şemasını
  yükseltebilir. `ioc_enricher.web.api.app` import edilmeden **önce**
  `IOC_WEB_ACCOUNTS_DB_PATH` değişkenini geçici bir dosyaya ayarla. Gerçek
  `accounts.db` dosyasına dokunma.
- **Veritabanı şeması:** Değişiklikten önce ne değişeceğini anlat, onay bekle ve
  yedek al.

## Çalışma biçimi

- Değiştirmeden önce ilgili kodu oku; küçük ve hedefli değişiklik yap.
- Mevcut mimariyi ve herkese açık API sözleşmelerini koru.
- Gerekçesini açıklamadan bağımlılık ekleme, ilgisiz dosyaları değiştirme.
- Dış girdiyi doğrula; provider, log ve belge içeriğini güvenilmez say.
- Yetki denetimi sunucuda yapılır. Parola, key ve JWT loglanmaz.
- Provider hataları hassas bilgi göstermeden ele alınır; dış isteklerde zaman
  aşımı kullanılır.
- Arayüze gizli değer konmaz: `VITE_` ile başlayan her değer herkese açıktır.

## Test

```bash
python -m pytest tests ioc_enricher/tests -q     # backend
cd frontend && npm run test && npm run build     # arayüz
```

- Davranış değişikliğine test ekle; önce ilgili testleri, sonra tamamını çalıştır.
- Backend kapsamı en az %80 kalmalıdır.
- Testi geçirmek için güvenlik denetimini kaldırma.
- Çalıştırmadığın testi geçti diye bildirme; çalıştırmadıklarını açıkça yaz.

Ayrıntılar: [Katkı rehberi](docs/tr/development/contributing.md),
[Test rehberi](docs/tr/development/testing.md).
