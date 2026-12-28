# Risk Puanlama

## 1. Genel Bakış

`core/scoring.py` (`RiskScorer.score(provider_results, ioc_value=None,
ioc_type=None)`), sağlayıcı verisini deterministik bir 0–100 skora, bir
seviyeye, okunabilir gerekçelere ve ne kadar kanıt bulunduğunu açıkça
belirten bir duruma dönüştürür. AI katmanı bunların hiçbirini değiştirmez.

Testler: `ioc_enricher/tests/test_scoring.py`, `test_scoring_accuracy.py`,
`test_scoring_evidence.py`, `test_eicar.py` ve `tests/adapter/test_scoring_*`
altındaki DTO testleri.

---

## 2. Sağlayıcı katkıları

Yalnızca `success` durumlu bir sağlayıcı sonucu puan ekler; `not_found`,
`error`, `timeout` ve `rate_limited` hiçbir şey eklemez.

| Sağlayıcı | Maks. | Kural (`int()` aşağı yuvarlar) |
|---|---|---|
| VirusTotal | 35 | `int(malicious / total_engines × 35)` + `min(5, int(suspicious / total_engines × 10))`, en fazla 35; `total_engines` yalnızca hüküm veren motorları sayar |
| AbuseIPDB | 25 | `int(abuse_confidence_score × 0.25)`, Tor çıkış düğümü için +5, en fazla 25 |
| AlienVault OTX | 15 | pulse 0 → 0, 1–2 → 5, 3–5 → 9, 6–10 → 12, daha fazla → 15 |
| Shodan | 10 | yüksek riskli portlar (21, 22, 23, 25, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 11211, 27017): `min(5, 2 × sayı)` + CVE'ler: `min(5, 2 × sayı)`, en fazla 10 |
| CrowdSec | 10 | `safe` / `benign` veya dolu `false_positives` → gerekçeyle 0; `malicious` → 10; `suspicious` → 3; diğerleri 0 (geçici katsayılar) |
| ZeroBounce | 5 | toxic +3, spam tuzağı +2, kötüye kullanım (abuse) +1, tek kullanımlık adres +1, 30 günden yeni e-posta alan adı +1, en fazla 5; invalid / catch-all / unknown / role-based 0 puan |

Toplam, sağlayıcı zarfıdır (`breakdown`). Tespit içermeyen VirusTotal
yanıtları açıklayıcı bir gerekçe ekler: "engine sonucu yok — verdict yok …"
veya "0/N engine malicious olarak işaretledi — şu provider'larla çelişiyor: …".

---

## 3. Kalibrasyon

Kalibrasyon skoru yalnızca yükseltebilir; her adım `score_adjustments` ve
`applied_floors` içinde listelenir, `calibration_note` ise sağlayıcı
zarfının üzerindeki bir nihai skoru açıklar.

**Hash IOC'leri (MD5/SHA1/SHA256)** — eşleşen ilk floor:

| VirusTotal kanıtı | Skor floor'u |
|---|---|
| oran ≥ 0,80 ve ≥ 20 motor | 85 |
| oran ≥ 0,50 ve ≥ 10 zararlı | 75 |
| oran ≥ 0,20 ve ≥ 5 zararlı | 55 |
| ≥ 10 zararlı, oran ne olursa olsun | 55 |
| güçlü VirusTotal (ilk satır) + OTX ≥ 10 / ≥ 25 pulse | 85 / 90 |

**IP ve domain IOC'leri** — VirusTotal'da zararlı diyen motor sayısına göre
(`network_vt_floor`); skor zaten daha yüksekse floor uygulanmaz:

| Kanıt | Skor floor'u |
|---|---|
| 5–9 motor | 35 (`MEDIUM`) |
| yalnızca domain: 5–9 motor ve OTX ≥ 5 pulse | 60 (`HIGH`) |
| ≥ 10 motor | 60 (`HIGH`) |
| ≥ 10 motor ve AbuseIPDB ≥ %90 | 70 (`HIGH`) |
| yalnızca domain: ≥ 10 motor ve OTX ≥ 10 pulse | 85 (`CRITICAL`) |
| ≥ 20 motor ve (AbuseIPDB ≥ %90 veya OTX ≥ 10 pulse) | 85 (`CRITICAL`) |

Eşleşen en yüksek satır geçerlidir. Domain satırları IP'leri bilerek dışarıda
bırakır: genel DNS sunucuları gibi temiz adresler de çok sayıda OTX pulse'ı
toplar.

İstisnalar: AbuseIPDB `is_tor` olan IP'lerde floor uygulanmaz, skor sağlayıcı
puanlarında kalır. CrowdSec (`safe`, `benign` veya dolu
`false_positives`) ya da AbuseIPDB whitelist IP'yi güvenilir sayıyorsa floor yine uygulanmaz; 5 veya daha fazla motor zararlı diyorsa
`risk.requires_human_review: true` olur ve çelişki gerekçelere yazılır.

Bilinen internet tarayıcıları: AbuseIPDB'nin `domain` alanı `censys.com`,
`shadowserver.org`, `modat.io` veya bunların bir alt alan adıysa floor
uygulanmaz, sağlayıcı puanları aynen kalır, `risk.requires_human_review: true`
olur ve uygulanmayan floor gerekçelere yazılır. Yalnızca `domain` alanına
bakılır; ters DNS (`hostnames`), ISP metni ve OTX etiketleri kullanılmaz.
AbuseIPDB yanıt vermediyse istisna yoktur. Liste kodda tek yerdedir:
`core/scoring.py` içindeki `KNOWN_SCANNER_DOMAINS`.

**Bilinen test dosyaları** (EICAR ailesi, `core/eicar.py`) skorlarını korur
ama bir operasyonel not ("safe by design … indicates working detection"),
`is_known_test_file: true`, en az 0,95 tespit güveni alır ve insan
incelemesi gerektirmez.

**URL IOC'leri** — URL biçimi (IP host, standart dışı port, şüpheli yol veya
uzantı, düz HTTP) en fazla 20 puan ekler; yalnızca biçime dayalı tek floor
üçlüdür: IP host + standart dışı port + çalıştırılabilir uzantı → 45. Daha
yüksek URL floor'ları sağlayıcı kanıtı gerektirir (VirusTotal tespitleri
veya zararlı kategori). Zararsız host allowlist'i yalnızca biçim kurallarını
kapatır.

VirusTotal tespitleri tek başına şu URL floor'larını koyar — eşleşen ilk satır:

| VirusTotal kanıtı | Skor floor'u |
|---|---|
| ≥ 20 zararlı | 70 (`HIGH`) |
| ≥ 10 zararlı veya en az 40 motorda oran ≥ 0,20 | 60 (`HIGH`) |
| ≥ 8 zararlı ve oran ≥ 0,10 | 45 (`MEDIUM`) |

---

## 4. Seviyeler

| Skor | Seviye |
|---|---|
| 0–20 | `LOW` |
| 21–50 | `MEDIUM` |
| 51–80 | `HIGH` |
| 81–100 | `CRITICAL` |

`SCORE_LOW_MAX` (20), `SCORE_MEDIUM_MAX` (50) ve `SCORE_HIGH_MAX` (80)
eşikleri değiştirir.

---

## 5. Kanıt durumu

| Alan | Anlamı |
|---|---|
| `provider_coverage.queried` | `unsupported` dışında sonuç döndüren sağlayıcılar |
| `provider_coverage.responded` | Değerlendirilecek bir şeyle `success` (VirusTotal için en az bir motor hükmü, CrowdSec için `unknown` dışında bir itibar gerekir) |
| `provider_coverage.not_found` | Yanıt verdi ama kayıt / analiz yoktu |
| `provider_coverage.failed` | `error`, `timeout` veya `rate_limited`; ayrıca `unavailable_providers` içinde listelenir |
| `evidence_status` | Kanıtla yanıt veren yoksa veya VirusTotal'ın hüküm vermediği bir hash veya URL `LOW` seviyesindeyse `insufficient_data`; aksi hâlde herhangi bir sağlayıcı başarısızsa `partial`; değilse `complete` |
| `verdict` | Gösterilecek sonuç: `insufficient_data` ise `UNKNOWN`, değilse `level` |
| `review_cause` | `risk.requires_human_review` nedeni: `conflict` (CrowdSec veya AbuseIPDB whitelist IP'yi güvenilir sayıyor) ya da `scanner` (bilinen internet tarayıcısı); ikisi de varsa `conflict` |
| `no_known_threat` | Yalnızca `LOW` skorda, VirusTotal hüküm verdiyse, zararlı veya şüpheli diyen motor yoksa ve AbuseIPDB (güven > %0 veya Tor) ya da CrowdSec (`malicious` veya `suspicious`) olumsuz sinyal vermiyorsa `true`; arayüz "bilinen bir tehdit yok" ifadesini yalnızca o zaman kullanır |

VirusTotal'da kaydı olmayan veya hiçbir motorun değerlendirmediği bir hash ya da URL'de OTX pulse'ları tek başına kanıt
sayılmaz: pulse bir bahistir, zararlı hükmü değildir.

Seviyeyi `evidence_status` ile birlikte okuyun: `partial` veya
`insufficient_data` kanıtlı bir `LOW`, "temiz" değil "yeterli kanıt yok"
demektir. Web arayüzü, raporlar ve CLI
bunu açıkça gösterir; `insufficient_data` için seviye yerine `UNKNOWN` yazar (bkz. [CLI Kullanımı](../cli/usage.md)).

---

## 6. Güven ve kanıt gücü

- `detection_confidence` (0–0,95) kanıtın kalitesini tartar: VirusTotal oran
  kademeleri, OTX pulse kademeleri, AbuseIPDB güven kademeleri, CrowdSec
  `malicious` itibarı ve URL'ler için güçlü VirusTotal sayıları,
  kategoriler ve (zararsız hostlarda değil) URL biçimi. Zayıf sinyalli çok
  sayıda yanıt veren sağlayıcı yine de düşük değer verir.
- `evidence_strength`; `none`, `weak`, `moderate`, `strong` veya
  `very_strong` olur.
- İnsan incelemesi (`ai_analysis.requires_human_review`) `insufficient_data`
  ve `risk.requires_human_review` için ve belirsiz bant `HUMAN_REVIEW_MIN`–`HUMAN_REVIEW_MAX` (35–65)
  içindeki skorlar için gerekir; kanıt `strong`/`very_strong` ise veya IOC
  bilinen bir test dosyasıysa gerekmez. AI bir inceleme işareti ekleyebilir
  ama asla kaldıramaz.

---

## 7. Çalışma örneği (örnek değerler)

Hash IOC'si; hüküm veren 70 motordan 60'ı zararlı, 2'si şüpheli; OTX 12
pulse; başka sağlayıcı yapılandırılmamış:

```
VirusTotal   int(60/70 × 35) = 30, şüpheli bonusu int(2/70 × 10) = 0   → 30
OTX          12 pulse                                                → 15
Zarf                                                                   45
Hash floor   oran 0,86 ≥ 0,80 ve 70 ≥ 20 motor → 85; OTX ≥ 10        → 85
Sonuç        85 → CRITICAL, evidence_status complete
```

---

## 8. Sınırlamalar

- Ağırlıklar ve floor'lar koddaki sabit sezgilerdir, kalibre edilmiş
  istatistiksel bir model değildir; seviye ve inceleme eşikleri dışında
  yapılandırılamaz.
- Sağlayıcı verisi yanlış, eski veya manipüle edilmiş olabilir; yüksek skor
  bir triage sinyalidir, kanıt değildir.
- Az sayıda motorun (1–4) işaretlediği gerçek tehditler `LOW` kalabilir. Aralık
  2026 denemesinde Talos'un BeaverTail altyapısı olarak yayımladığı
  172.86.88.188 ve 144.172.112.50 (3'er motor) 13 puan aldı.
- Paylaşımlı hosting IP'leri, üzerlerindeki başka sitelerin raporları yüzünden
  `MEDIUM` görünebilir: GitHub Pages 185.199.111.153 (28) ve Netlify 75.2.60.5
  (23). Bu puan AbuseIPDB ve OTX'ten gelir, floor'lardan değil.
- Başarısız sağlayıcılar daha sonra yeniden denenmek yerine skora
  katılmaz; `unavailable_providers` değerini kontrol edin.
- Önbellek isabeti skoru, `CACHE_TTL_HOURS` kadar eski olabilecek önbellekteki
  sağlayıcı verisinden yeniden hesaplar.

---

## 9. İlgili Belgeler

- [Zenginleştirme Motoru](../features/enrichment-engine.md)
- [Sağlayıcı Genel Bakışı](../providers/overview.md)
- [AI Analizi](../features/ai-analysis.md)
- [Test: test_scoring](../tests/test_scoring.md)
