# Analiz sayfası — boş durum (design)

**Tarih:** 2026-11-10 · **Onaylanan taslak:** `analyze-empty.html` (v1) + lejant seçeneği **B**

## Neden
Analiz sayfası sonuç yokken ekranın yarısı boş kalıyor. Kullanıcı ilk analizden
önce ne girebileceğini, hangi kaynakların yanıt vereceğini ve sonucun nasıl
okunacağını görmeli; daha önce baktığı IOC'lere tek tıkla dönebilmeli.

## Hedefler (kullanıcının onayladığı 4 blok)
1. **Hızlı başlangıç** — formun içinde: yazarken canlı "Algılanan tür: …" ipucu;
   formun altında tür başına örnek etiketler (IP `8.8.8.8`, DOMAIN `example.com`,
   URL `https://example.com/login`, HASH EICAR MD5 `44d88612fea8a8f36de82e1278abb02f`,
   E-POSTA `user@example.com`). Tıklama kutuyu doldurur, analizi **başlatmaz**.
2. **Sorgulanacak kaynaklar** — tür sekmeleri (IP / Domain / URL / Hash / E-posta);
   seçili tür için her provider: "key doğrulandı" ya da "key yok → atlanacak";
   beklenen kapsam `n / m` çubuğu; eksik key varsa API Key'lerim bağlantısı.
   Sekme, yazılan IOC'nin algılanan türünü izler; kullanıcı sekmeyi elle de değiştirebilir.
3. **Son analizlerim** — bu sekmede yapılan son 8 analiz (IOC, tür, risk rozeti,
   göreli zaman). Tıklama aynı IOC'yi cache açık olarak analiz eder. "Temizle" düğmesi.
4. **Sonuç nasıl okunur** — seçenek B: Kritik → Düşük alt alta; her satırda renkli
   nokta + seviye adı + eylem etiketi (Engelle / İncele / İzle / İşlem yok);
   tıklanınca kısa "Neden …? / Ne yapmalı?" açılır (hepsi başta kapalı).
   Altında Güven / Kapsam tanımı. Renk çubuğu **yok**.

Yerleşim: form üstte tam genişlik; altında xl'de 3 sütun (Son analizlerim · Kaynaklar ·
Nasıl okunur), daha dar ekranlarda alt alta. Sonuç geldiğinde 3 kart kaybolur.

## Kısıtlar
- Backend'e ve veritabanına dokunulmaz; yalnızca mevcut uç noktalar.
- Provider ↔ tür eşlemesi frontend kataloğunda (`lib/providerCatalog.ts`) tutulur;
  backend `SUPPORTED_IOC_TYPES` ile 2026-11-10'da doğrulandı.
- Son analizler yalnızca `sessionStorage`'da, kullanıcı adına göre ayrı anahtarda;
  sunucuya gönderilmez; çıkışta ve oturum kaybında silinir. Okunan veri güvenilmez
  kabul edilir ve doğrulanır.
- Mevcut testid'ler, rol mantığı ve key kapısı değişmez. WCAG AA kontrast.

## Kapsam dışı / anti-hedefler
- Sunucu tarafı analiz geçmişi (backend gerektirir).
- Örnek etikete tıklayınca otomatik analiz (kullanıcı key/kota harcar).
- Skor eşiklerini gösterme (sunucu ayarıyla değişebilir; frontend göremez).

## Kurucuya bırakılanlar (benim kararlarım)
- Tür algılama backend `IOCValidator._detect_type` sırasını izler (yalnızca ipucu; karar sunucuda).
- "Ne yapmalı" metinleri `core/scoring.py` kurallarından türetilen kısa SOC önerileri.
- Son analizler kartı boşken kısa bir açıklama gösterir.
