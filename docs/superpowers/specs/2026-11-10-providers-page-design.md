# Provider'lar sayfası (design)

**Tarih:** 2026-11-10 · **Onaylanan taslak:** `providers-mix-v2.html`, karışım **2 (A + D)** ("2 MÜTHİŞ onu yap")

## Kullanıcının kesin istekleri
- Her provider'ın **orijinal logosu**, sayfaya uyumlu (eş boyutlu, yuvarlak köşeli "uygulama ikonu" karosu).
- "Yapılandırıldı / Aktif / Devre dışı" yazan yerler **tıklanabilir**; devre dışı olana basınca
  API Key'lerim'e (o provider'a) gider.
- Genel skordaki provider **katsayıları pasta (halka) grafikte**; kullanıcı ileride kendi
  regresyonunu yapacak → katsayılar tek bir yerde tutulur.

## Yerleşim (karışım 2)
- Üstte iki kart: (1) katsayı halka grafiği + lejant (ad, katsayı, %) + not;
  (2) "N / M aktif kaynak", aktif katsayı çubuğu, eksik provider'lar için "+katsayı ›" bağlantıları.
- Altta 3 sütun kart: logo, ad, desteklenen türler, katsayı, "Kontrol eder" listesi, tıklanabilir
  durum etiketleri, maskeli key + son doğrulama, "Key nasıl alınır?" (rehber varsa) ya da resmî dokümantasyon.

## Kararlar (benim)
- **Gerçek:** backend'de regresyon yok; katsayılar `core/scoring.py`'deki sabit üst puanlar
  (VT 35, AbuseIPDB 25, OTX 15, Shodan 10, GreyNoise 10, ZeroBounce 5). Frontend'de
  `lib/providerWeights.ts` tek kaynak; değişince grafik ve kartlar güncellenir. (Backend skoru değişmez.)
- "Kontrol eder" metinleri `core/scoring.py` sinyallerinden.
- Kartlar sunucunun bildirdiği provider'lar için çizilir (katalog dışı olan logosuz, baş harfli karo).
  Halka grafik puanlama modelini gösterdiği için katalogdaki altı provider'ı içerir.
- Durum: kayıtlı hesapla girişte kullanıcının key durumu (Aktif / Doğrulanmadı / Devre dışı);
  aksi halde sunucu durumu ("Yapılandırıldı/API key yok", "Aktif/Devre dışı") — mevcut testid'ler korunur.
  Tüm durum etiketleri `/settings/api-keys#provider-<id>` bağlantısıdır; API Key'lerim sayfası bu
  bağlantıyla o provider'a kaydırır ve odaklar.
- Logolar provider'ların resmî sitelerinden alındı, `src/assets/providers/` altında 128 px PNG / SVG
  olarak paketlenir (CSP `img-src 'self' data:` dış görsele izin vermez). Logolar sahiplerinin
  ticari markasıdır; yalnızca entegrasyonu tanımlamak için kullanılır.
- Halka grafik: doğrulanmış kategorik palet (koyu zeminde 6 kontrol geçti), dilimler arası 2 px boşluk,
  dilim üzerinde `<title>` ipucu, değerler lejantta yazılı.
- E2E `providers page` testi, ad artık lejantta da geçtiği için kart başlığını (heading) arar.
