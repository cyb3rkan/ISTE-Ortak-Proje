# UI yeniden tasarımı — "Komuta Merkezi" (A + D + E + G + H)

Tarih: 2026-11-09 · Durum: kullanıcı onayladı (mockup v4 + v6 hover menü)

## Amaç ve neden

Kullanıcı mevcut arayüzü beğenmiyor: düz lacivert zemin, birbirine benzeyen kartlar,
çok metin, zayıf hiyerarşi, ikon yok. Hedef "yeni nesil" ama sakin bir SOC aracı:
uzun süre bakılınca göz yormayan, bilgiyi önce karar sonra kanıt sırasıyla veren,
hem normal kullanıcıya hem SOC analistine hitap eden bir arayüz.

Araştırma (Linear/Vercel, Infoblox Dossier, Magnet IOC Insights, Security Copilot,
Raycast/Perplexity) koyu-öncelikli, ölçülü, hiyerarşisi güçlü düzenlere işaret ediyor.
Neon/cyberpunk stili bilerek elendi (yorucu).

## Hedefler

1. **Görsel dil (kullanıcı onaylı, v4):** dümdüz siyah yerine katmanlı degrade zemin
   (üstte lacivert-mor `#2a2470`, sağ üstte petrol `#0f3b4f`, alta doğru `#0a0a14`);
   yarı saydam "cam" yüzeyler (~%20–30 opaklık, blur); kenarlara doğru sönen degrade
   kenarlıklar ve ayırıcılar; risk rengine göre **degrade yazılı değerler** (%100, 12/94,
   78, %86); hafif parlayan degrade ilerleme çubukları. Vurgu rengi indigo.
2. **A · Komuta Merkezi:** sonuç ekranı "bento" — en büyük kart karar + skor halkası,
   yanında provider/MITRE kartları.
3. **D · Spotlight:** her sayfadan `Ctrl/⌘+K` ile açılan komut paleti (IOC ara + sayfaya
   git); analiz ekranında büyük arama kutusu; karar kartında düz Türkçe "cevap" cümlesi.
4. **E · AI paneli:** geniş ekranda sonucun sağında kapatılabilir AI paneli (özet +
   numaralı önerilen adımlar), dar ekranda akış içinde.
5. **G · Terminal görünümü + kısayollar (analist):** sonuçta açılıp kapanan kompakt
   monospace görünüm; ekranda görünen kısayollar (`Ctrl+K` ara, `C` IOC kopyala,
   `T` terminal, `I` AI paneli). Kısayollar yazı alanlarında çalışmaz.
6. **H · Rapor belgesi:** `/reports/:id` sayfası belge düzeni, solda yapışkan içindekiler
   (bölümlere atlama), vurgulu karar kutusu, yazdırma dostu.
7. **Hover menü (v6):** masaüstünde solda yalnız ikonlar; fareyle üzerine gelince
   (~90 ms gecikme, ~220 ms geçiş) içeriği itmeden, buzlu cam katman olarak sağa açılıp
   yazıları gösterir; klavye odağında da açılır; `prefers-reduced-motion`'da animasyonsuz.
   Mobilde bugünkü alt gezinme kalır.
8. Tüm diğer sayfalar (giriş, kayıt, doğrulama, parola, API Key'lerim, Hesabım,
   Güvenlik/MFA, Kullanıcılar, Provider'lar, Cache, Toplu analiz, 404) aynı görsel dile geçer.

## Hedef dışı (kapsamda değil)

- Backend, API, veritabanı, rapor şeması — **hiç değişmez**.
- Yeni veri/özellik: "Raporlar listesi" (backend ucu yok), geçmiş analiz listesi,
  sunucuda tutulan tercih. Menüde "Raporlar" maddesi **olmayacak**.
- Açık tema.

## Anti-hedefler (çalışsa bile başarısızlık sayılır)

- Rol bazlı rapor ayrımı, sıkı key modu, key kapısı (ProviderKeyGate), giriş/MFA,
  CSRF/oturum yenileme davranışından herhangi birinin değişmesi.
- Var olan bir `data-testid`, erişilebilir ad ("IOC (indicator)", "Analiz Et",
  "Çıkış Yap", "Primary" menüsü, mobil menü 5 bağlantı/44 px) veya testin kırılması.
- WCAG AA altına düşen metin kontrastı; odak halkasının kaybolması.
- CSP ihlali: dış kaynaktan font/script yükleme.

## Kısıtlar

- React 18 + React Router 7 + Tailwind v4 (`@theme` token'ları). Mevcut anlamsal
  token'lar (`surface`, `surface-raised`, `surface-border`, `accent`, `risk-*`) korunur,
  değerleri değişir — tüm sayfalar yeni zemine otomatik geçer.
- nginx CSP: `font-src 'self'`, `style-src 'self' 'unsafe-inline'`, `script-src 'self'`.
  Fontlar paketle gömülür.
- Testler sınıflara değil metin/rol/testid'e bağlı (doğrulandı) — görsel değişiklik güvenli.

## Kararlar

| Konu | Karar | Kimin |
|---|---|---|
| Yön | A temel + D + E + G + H | kullanıcı |
| Zemin | katmanlı degrade (v4 paleti) | kullanıcı |
| Değerler | risk rengine göre degrade yazı | kullanıcı |
| Şeffaflık/çizgiler | daha şeffaf cam, sönen degrade kenarlık/ayırıcı | kullanıcı |
| Menü | hover ile açılan ikon rayı | kullanıcı |
| Fontlar | Inter (arayüz) + JetBrains Mono (IOC/veri), `@fontsource-variable/*` ile gömülü — **yeni bağımlılık**: CSP dış fontu engellediği için | builder |
| İkonlar | kütüphane yok; projede küçük satır içi SVG ikon seti (Lucide çizgi stili) | builder |
| Vurgu | indigo `#818cf8`/`#6366f1`, ikincil cyan | builder |
| Cevap cümlesi | yeni metin üretilmez: AI kaynaklıysa `ai_analysis.summary`, değilse mevcut sade-rapor başlığı / ilk risk gerekçesi | builder |
| Komut paleti IOC araması | `/analyze`'a IOC ile gider ve analizi başlatır (kullanıcı Enter'a bastığı için niyet açık); key kapısı kapalıysa başlatmaz | builder |
| AI panel durumu | açık/kapalı yalnızca bileşen state'i (kalıcı değil) | builder |

## Builder'a bırakılanlar

Boşluk ölçeği, kart içi düzenin küçük ayrıntıları, ikon çizimleri, animasyon eğrileri
(belirtilen süreler içinde), hangi metriklerin hangi risk rengiyle boyanacağı
(anlam bazlı: kırmızı = zararlı tespit, turuncu = yüksek/abuse, sarı = şüpheli,
yeşil = temiz/tam kapsam, indigo = nötr/güven/MITRE).

## Doğrulama

Her aşamada: `npm run test`, `npm run build`, ilgili e2e; sonda tam e2e + ekran
görüntüleriyle görsel kontrol (1440, 1024, 375 px), kontrast kontrolü. Backend testleri
çalıştırılır ama backend dosyası değişmez.
