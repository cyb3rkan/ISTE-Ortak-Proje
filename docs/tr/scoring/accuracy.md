# Doğruluk ölçümü

Risk seviyelerinin doğruluğu 27 Aralık 2026'da 40'ar IOC'lik iki kör testle
ölçüldü. Bu sayfa yöntemi, sonuçları ve sonuçların sınırlarını anlatır.
Puanlama kuralları için bkz. [Risk Puanlama Modeli](risk-scoring.md).

Sonuçları okumadan önce bilinmesi gerekenler:

- **Eşikler ilk testten sonra değişti.** İlk testin sonuçları eski kurallara
  (`a9343b2`), doğrulama testinin sonuçları yeni kurallara (`0fdbed3`) aittir.
- **İki test de GreyNoise verisi olmadan yapıldı** (anahtar reddedildi). Yerine
  sonradan eklenen CrowdSec'in etkisi hiç ölçülmedi.
- Örneklem küçük, güven aralıkları geniştir.

---

## 1. Yöntem

"Kör", cevap anahtarının hiçbir IOC programda çalıştırılmadan önce yazılıp
SHA-256 özetiyle sabitlenmesi demektir. Etiketler yayımlanmış kaynaklardan
geldi. Doğrulama testinin yöntem kaydı, seçimde VirusTotal, AbuseIPDB, OTX,
GreyNoise ve Shodan'a bakılmadığını belirtir; ilk testin kaydında bu konuda bir
not yoktur. Havuzlar sabit bir tohumla karıştırıldı. Repoda, git geçmişinde veya
önbellekte geçen göstergeler elendi. Zararlı adreslere bağlanılmadı.

| | İlk test | Doğrulama testi |
|---|---|---|
| Amaç | Eski kuralları ölçmek | Yeni kuralları, görülmemiş IOC'lerle sınamak |
| Etiketler | 10 `LOW`, 10 `MEDIUM`, 10 `HIGH`, 10 `CRITICAL` | 20 zararlı, 20 temiz |
| Bu sayfada "zararlı" | `HIGH` ve `CRITICAL` etiketli 20 IOC | 20 zararlı |
| Bu sayfada "temiz" | `LOW` etiketli 10 IOC | 20 temiz |
| Zararlı kaynakları | Üretici raporları, resmî uyarılar, tehdit listeleri | Üretici yazıları, OpenPhish, PhishTank |
| Temiz kaynakları | Resmî IP, alan adı ve dosya özeti listeleri | Aynı türden resmî listeler, cdnjs, winget |
| Cevap anahtarı (SHA-256) | `4f07d77f…f444d9` | `8dac0dd7…2b40de09` |

İlk test iki kez çalıştırıldı; hiçbir IOC'nin seviyesi değişmedi. Doğrulama
testinde ilk testin IOC'leri kullanılmadı.

Aralıklar %95 Wilson güven aralığıdır.

---

## 2. Sonuçlar

**Yakalama**, zararlı IOC'lerden belirtilen seviyeye ulaşanların oranıdır.
**Yanlış alarm**, temiz IOC'lerden aynı seviyeye ulaşanların oranıdır.

### `HIGH` ve üstü

| Ölçüm | İlk test (eski kurallar) | Doğrulama testi (yeni kurallar) |
|---|---|---|
| Yakalama | 15/20 = %75 (%53,1–%88,8) | 16/20 = %80 (%58,4–%91,9) |
| Yanlış alarm | 0/10 = %0 (%0,0–%27,8) | 0/20 = %0 (%0,0–%16,1) |

### `MEDIUM` ve üstü

| Ölçüm | İlk test (eski kurallar) | Doğrulama testi (yeni kurallar) |
|---|---|---|
| Yakalama | 17/20 = %85 (%64,0–%94,8) | 18/20 = %90 (%69,9–%97,2) |
| Yanlış alarm | 0/10 = %0 (%0,0–%27,8) | 0/20 = %0 (%0,0–%16,1) |

### Diğer ölçümler

| Ölçüm | İlk test | Doğrulama testi |
|---|---|---|
| Zararlıya `LOW` denmesi | 3/20 = %15 (%5,2–%36,0) | 1/20 = %5 (%0,9–%23,6) |
| Zararlının "Bilinmiyor" kalması | 0/20 = %0 (%0,0–%16,1) | 1/20 = %5 (%0,9–%23,6) |
| Dört seviyede tam isabet | 19/40 = %47,5 (%32,9–%62,5) | ölçülmedi (iki etiket var) |
| Karşılaştırma: yalnız "VirusTotal'da en az 5 motor" kuralı, yakalama | 17/20 = %85 (%64,0–%94,8) | 18/20 = %90 (%69,9–%97,2) |

İlk testte `MEDIUM` etiketli 10 IOC'nin 6'sı `LOW`, 3'ü `MEDIUM`, 1'i `HIGH`
çıktı. Bunlar yakalama ve yanlış alarm oranlarına girmez.

### `HIGH` seviyesine ulaşmayan zararlılar

| Test | Gösterge | Çıkan | VirusTotal |
|---|---|---|---|
| İlk | `144[.]91[.]98[.]162` | `LOW` | 1/92 |
| İlk | `201[.]58[.]151[.]47` | `LOW` | 2/92 |
| İlk | `hxxps://xxkren[.]hkg[.]bcebos[.]com/king134[.]bin` | `LOW` | 1/93 |
| İlk | `multirbx[.]foo` | `MEDIUM` | 9/92 |
| İlk | `hxxps://cdnbox7258[.]com/ue/c/Vp8d6FAo` | `MEDIUM` | 11/93 |
| Doğrulama | `martystrophies[.]screenconnect[.]com` üzerindeki bir URL | `LOW` | 1/93 |
| Doğrulama | `orders-amazon-com[.]advancedfences[.]com` üzerindeki bir URL | `MEDIUM` | 5/93 |
| Doğrulama | `167[.]254[.]242[.]39` | `MEDIUM` | 7/92 |
| Doğrulama | `1d5a933bd2…5f3a` (hash) | Bilinmiyor | kayıt yok |

`LOW` çıkanları sağlayıcılar neredeyse hiç işaretlemiyordu; eşik değişikliği
bunları yakalamaz.

---

## 3. İlk testten sonra değişenler

Üç kural eklendi (`0fdbed3`):

- Domain: 5–9 motor ve en az 5 OTX pulse → skor tabanı 60.
- Domain: en az 10 motor ve en az 10 OTX pulse → skor tabanı 85.
- URL: en az 10 motor → skor tabanı 60 (önceden 45).

Doğrulama testinin kayıtlı yanıtları iki kuralla da puanlandı. Eski kurallar
`HIGH` ve üstünde 15/20, yeni kurallar 16/20 yakaladı; `MEDIUM` ve üstünde ikisi
de 18/20 yakaladı. İkisinde de yanlış alarm yoktu. Bir IOC'lik fark, yeni
kuralların daha iyi olduğunu kanıtlamaz.

Yeni kurallar ilk testin verisinde `HIGH` ve üstünde 17/20 yakalıyor. Kurallar o
veriye bakılarak yazıldığı için bu sayı iyimserdir ve doğruluk ölçümü sayılmaz.

Doğrulama testinden sonra, VirusTotal'ın değerlendirmediği `LOW` bir URL de hash
gibi "Bilinmiyor" sayıldı. Bu, kayıtlı veride 3 temiz URL'yi `LOW` yerine
"Bilinmiyor" yapar (3/20 = %15, %5,2–%36,0). Yukarıdaki yakalama ve yanlış alarm
oranları değişmez.

---

## 4. Sınırlamalar

- **Küçük örneklem.** Yanlış alarmın 0 olması, gerçek oranın 0 olduğu anlamına
  gelmez: doğrulama testinde üst sınır %16,1'dir. İki testin aralıkları büyük
  ölçüde örtüşür; %75 ile %80 arasındaki fark bir iyileşme kanıtı değildir.
- **Testler doğrudan karşılaştırılamaz.** IOC'ler, etiket düzeni ve kurallar farklıdır.
- **Eksik sağlayıcılar.** GreyNoise hiçbir IP'de yanıt vermedi (ilk testte 11,
  doğrulama testinde 5 IP). Shodan ilk testte 22 sorgunun 16'sında, doğrulama
  testinde 20 sorgunun 19'unda hata verdi.
- **CrowdSec ölçülmedi.** Ağırlıkları geçicidir.
- **Basit kuraldan üstün değil.** "En az 5 motor" kuralı `HIGH` ve üstünden daha
  çok zararlı yakaladı, `MEDIUM` ve üstüyle eşit kaldı; onda da yanlış alarm yoktu.
- **`CRITICAL` ayrımı zayıf.** İlk testte `CRITICAL` etiketli 10 IOC'den hiçbiri
  `CRITICAL` çıkmadı (9 `HIGH`, 1 `LOW`).
- **Tartışmalı etiketler.** İlk testte 5, doğrulama testinde 3 etiket çalıştırmadan
  önce tartışmalı diye işaretlendi. Doğrulama testinde bunlar çıkarılınca `HIGH`
  ve üstü yakalama 16/18 olur (%67,2–%96,9).
- **Seçim yanlılığı.** Zararlılar yayımlanmış raporlardan ve listelerden geldi.
  Henüz raporlanmamış tehditlerde yakalama daha düşük olabilir. Temizler de
  bilinen, resmî kaynaklardandır; günlük trafikteki dağılımı temsil etmez.
- **Tek an.** Sağlayıcı yanıtları zamanla değişir. Sonuçlar test gününe aittir.
