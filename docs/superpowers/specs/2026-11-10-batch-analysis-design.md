# Toplu analiz iyileştirmeleri (design)

**Tarih:** 2026-11-10 · **Onaylanan taslak:** `batch-v1.html` (6 öneri, kullanıcı: "Çok beğendim bunu yap")

## Neden
SOC ekipleri IOC'leri çoğunlukla ham metin içinde alır (tehdit raporu, log, e-posta) ve
çoğu zaman "defang" edilmiş yazımla (`hxxp://evil[.]com`). Bugünkü form yalnızca satır
satır temiz liste kabul ediyor; sonuçlar da sayfadan dışarı alınamıyor.

## Hedefler
1. **Metinden IOC çıkar** — yapıştırılan herhangi bir metinden IP/IPv6, domain, URL, hash,
   e-posta ayıklanır ve kutuya her satıra bir IOC olarak yazılır. Ek araçlar: "Defang düzelt"
   (metni yerinde düzeltir), "Geçersizleri kaldır", "Temizle".
2. **Dosyadan yükle** — .txt / .csv sürükle-bırak veya dosya seç; dosya tarayıcıda okunur
   (sunucuya yüklenmez), içindeki IOC'ler çıkarılıp listeye eklenir. En fazla 1 MB.
3. **Canlı önizleme** — her satır: tür etiketi; "düzeltildi" (defang); "tekrar · atlandı";
   "tanınmadı". Sayaç `n / 50` + çubuk, tür dağılımı.
4. **Kaynak kapsamı** — listede bulunan her tür için doğrulanmış key'lerle kaç kaynağın
   yanıt vereceği (ör. `IP 2/5 · E-posta 0/1 → sonuç alınamaz`).
5. **Risk dağılımı** — özet kartında Kritik/Yüksek/Orta/Düşük/Başarısız tek renkli çubuk + lejant.
6. **Tablo işlemleri** — satır seçimi + "Seçilenleri kopyala (n)"; CSV indir; JSON indir;
   "Başarısızları yeniden dene".

## Kısıtlar
- Backend/veritabanı değişmez; mevcut `/enrich/batch` ve `/enrich` kullanılır.
- Mevcut testid'ler, etiketler ("her satıra bir", "Yok sayılan tekrar", "Analiz Et (N IOC)"),
  tek metin kutusu, filtreler, sütun başlıkları ve "Başarısız kayıtlar" listesi korunur.
- Gönderilen değerler defang'den arındırılmış (refang) değerlerdir; önizlemede görünür.
- CSV, formül enjeksiyonuna karşı korunur (OWASP: `= + - @ tab CR` ile başlayan hücre `'` ile başlar).
- Dosya içeriği ve dışa aktarımlar yalnızca tarayıcıda işlenir.

## Benim kararlarım
- Tanınmayan satırlar **otomatik atılmaz** (kullanıcı tür seçmiş olabilir; karar sunucuda);
  önizlemede "tanınmadı" olarak işaretlenir ve "Geçersizleri kaldır" ile silinebilir.
- Başarısızlar mevcut "Başarısız kayıtlar" listesinde kalır (tablo satırı olmaz).
- "Yeniden dene" yalnızca `validation_error` dışındaki hataları yeniden gönderir; yeni
  sonuçlar mevcut sonuçlarla birleştirilir.
- JSON dışa aktarımı (tam DTO) yalnızca analist görünümünde; CSV herkes için.
- Seçim başlangıçta boş; başlıktaki kutu görünen (filtrelenmiş) satırları seçer.
- Metinden çıkarmada dosya uzantısı gibi görünen "domain"ler (exe, dll, txt, pdf, zip, js,
  json, png, jpg, log, csv, doc/docx, xls/xlsx, ps1, bat, sh, py) atlanır.
