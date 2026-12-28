# MITRE ATT&CK Eşleme

## 1. Genel Bakış

`mitre/mapper.py` (`MITREMapper.map(ioc_type, provider_results)`), sağlayıcı
sinyallerini sabit, yerel kurallarla MITRE ATT&CK tekniklerine eşler — harici
API yoktur. Bir teknik yalnızca bir sağlayıcı sinyali onu özel olarak
destekliyorsa üretilir; genel itibar (bir IP için VirusTotal zararlı sayısı,
AbuseIPDB güveni, OTX pulse sayısı) komuta-kontrol veya dinamik çözümleme
kanıtı olarak **sayılmaz**.

Her kayıt `tactic`, `technique_id`, `technique_name`, `description`, bir
`basis` (dayanak) ve onu tetikleyen `evidence` taşır. Teknikler kimliğe göre
tekilleştirilir; destekleyen ilk sinyal kazanır.

Testler: `ioc_enricher/tests/test_aggregator_mitre.py`.

---

## 2. Dayanak

| `basis` | Anlamı | Örnek |
|---|---|---|
| `observed` | Sağlayıcı davranışı doğrudan gözlemledi | CrowdSec motorları IP'nin tarama yaptığını gördü |
| `reported` | Tehdit istihbaratı raporları veya kategoriler davranışı atfediyor | AbuseIPDB kaba kuvvet raporları, VirusTotal C2 kategorisi |
| `contextual` | Davranışı *mümkün kılabilecek* altyapı veya açıklık | Tor çıkış düğümü, açıktaki CVE'ler, sızmış kimlik bilgileri |

---

## 3. Kurallar

| Sinyal | Sağlayıcı | Teknik | Taktik (üretildiği gibi) | Dayanak |
|---|---|---|---|---|
| **Hash** için zararlı tespitler | VirusTotal | T1204 User Execution | Execution | reported |
| **URL** için zararlı tespitler | VirusTotal | T1566 Phishing | Initial Access | reported |
| C2 terimi içeren kategori | VirusTotal | T1071 Application Layer Protocol | Command and Control | reported |
| **Alan adında** "dynamic dns" kategorisi | VirusTotal | T1568 Dynamic Resolution | Command and Control | contextual |
| Tor çıkış düğümü | AbuseIPDB | T1090 Proxy | Command and Control | contextual |
| Rapor kategorisi 14 (Port Scan) | AbuseIPDB | T1595 Active Scanning | Reconnaissance | reported |
| Rapor kategorisi 18 (Brute-Force) veya 22 (SSH) | AbuseIPDB | T1110 Brute Force | Credential Access | reported |
| Rapor kategorisi 21 (Web App Attack) | AbuseIPDB | T1190 Exploit Public-Facing Application | Initial Access | reported |
| Hosttaki CVE kimlikleri | Shodan | T1190 Exploit Public-Facing Application | Initial Access | contextual |
| `…:scan` davranışı ve güvenilir sayılmayan IP | CrowdSec | T1595 Active Scanning | Reconnaissance | observed |
| C2 terimi içeren pulse adı | AlienVault OTX | T1071 Application Layer Protocol | Command and Control | reported |
| Toxic adres (kötüye kullanım/spam, bot hesabı) | ZeroBounce | T1566 Phishing | Initial Access | contextual |

C2 terimleri (büyük/küçük harf duyarsız, tam sözcük): `c2`, `c&c`, `cnc`,
`command and control`, `botnet`, `cobalt strike`, `beacon`.

Taktik adları eşleyicinin ürettiği adlardır; her teknik tek bir taktik
taşır. ATT&CK, T1078 Valid Accounts'u Stealth, Persistence, Privilege
Escalation ve Initial Access altında listeler (teknik sayfası sürüm 3.0);
sızmış kimlik bilgileri bir giriş yolu olduğu için eşleyici Initial Access
kullanır. Taktik adlarını başkalarına raporlamadan önce güncel ATT&CK
matrisiyle karşılaştırın — ATT&CK sürümler arasında taktikleri yeniden
adlandırır ve taşır.

---

## 4. Çıktı

```json
{
  "tactic": "Command and Control",
  "technique_id": "T1090",
  "technique_name": "Proxy",
  "description": "IP is a Tor exit node / anonymisation proxy. … infrastructure context, not proof of malicious use.",
  "basis": "contextual",
  "evidence": "AbuseIPDB: Tor exit node."
}
```

CLI teknikleri "MITRE ATT&CK" başlığı altında yazdırır; web API bunları
`mitre[]` içinde döndürür; arayüz taktiğe göre gruplar ve attack.mitre.org'a
bağlantı verir (`rel="noopener noreferrer"`). Önbellek isabetinde eşleme,
önbellekteki sağlayıcı verisinden yeniden hesaplanır.

---

## 5. Sınırlamalar

- Eşleme, analist için sezgisel bir yol göstericidir; düşman davranışının
  doğrulanmış bir atfı değildir. Özellikle `contextual` kayıtlar altyapının
  neyi *mümkün kılabileceğini* anlatır.
- Yalnızca tablodaki sinyaller kullanılır; yanıt vermeyen sağlayıcılar hiçbir
  şey katmaz.
- Taktik etiketleri koddaki sabit bir tablodan gelir (yukarıdaki nota
  bakın).

---

## 6. İlgili Belgeler

- [Zenginleştirme Motoru](enrichment-engine.md)
- [Sağlayıcı Genel Bakışı](../providers/overview.md)
- [Risk Puanlama](../scoring/risk-scoring.md)
- [Test: test_aggregator_mitre](../tests/test_aggregator_mitre.md)
