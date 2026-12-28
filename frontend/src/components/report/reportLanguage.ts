/**
 * Rapor ekranının saf (yan etkisiz) metin ve türetme yardımcıları.
 *
 * Kurallar:
 *  - Yalnızca DTO'da gerçekten gelen değerler kullanılır; eksik/`null` alan
 *    sıfır, `false` veya "temiz" kabul edilmez — o cümle hiç üretilmez.
 *  - Skor, seviye veya güven yeniden hesaplanmaz.
 *  - Alan adları ve durum değerleri backend sözleşmesinden alınmıştır:
 *    `web/mappers.py::_PROVIDER_SAFE_FIELDS`, `models/result.py::ProviderStatus`,
 *    `core/scoring.py::_evidence_coverage`.
 */

import { isMonthlyQuota } from "@/lib/completion";
import { crowdsecFacts, levelLabel, reputationLabel } from "@/lib/crowdsec";
import type { CompletionDTO, ProviderResultDTO } from "@/types/api";

// ---------------------------------------------------------------------------
// Küçük tip korumaları
// ---------------------------------------------------------------------------

export function num(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function str(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value : null;
}

function bool(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((v): v is string => typeof v === "string" && v.length > 0)
    : [];
}

// ---------------------------------------------------------------------------
// IOC türü
// ---------------------------------------------------------------------------

// IOC type adları teknik terimdir; İngilizce gösterilir.
const IOC_TYPE_PLAIN: Readonly<Record<string, string>> = {
  ipv4: "IPv4",
  ipv6: "IPv6",
  domain: "domain",
  url: "URL",
  hash: "hash",
  md5: "MD5 hash",
  sha1: "SHA1 hash",
  sha256: "SHA256 hash",
  email: "email",
};

export function plainIocType(iocType: string): string {
  return IOC_TYPE_PLAIN[iocType.toLowerCase()] ?? "IOC";
}

// ---------------------------------------------------------------------------
// Zaman
// ---------------------------------------------------------------------------

/**
 * ISO tarih dizesini veya epoch saniyesini (VirusTotal `last_analysis_date`)
 * okunur yerel tarihe çevirir. Çözümlenemeyen değer için `null` döner.
 */
// ISO date-time without an offset. The backend stamps results with naive
// `datetime.utcnow()` and some providers send naive UTC too; reading them as
// local time would shift every time by the viewer's UTC offset.
const NAIVE_ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/;

/** Parse a timestamp string to epoch ms; offset-less date-times are UTC. */
export function parseTimestamp(value: string): number | null {
  const text = value.trim();
  if (!text) return null;
  const parsed = Date.parse(NAIVE_ISO_DATETIME.test(text) ? `${text}Z` : text);
  return Number.isNaN(parsed) ? null : parsed;
}

export function formatTimestamp(value: unknown): string | null {
  let date: Date | null = null;
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    // Epoch saniye (VT) — milisaniye değil.
    date = new Date(value * 1000);
  } else if (typeof value === "string") {
    const parsed = parseTimestamp(value);
    if (parsed != null) date = new Date(parsed);
  }
  if (!date || Number.isNaN(date.getTime())) return null;
  return new Intl.DateTimeFormat("tr-TR", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

/** Zaman bilgisi taşıyan sağlayıcı alanları. */
export const TIME_FIELDS: ReadonlySet<string> = new Set([
  "last_analysis_date",
  "last_reported_at",
  "last_update",
  "first_seen",
  "last_seen",
]);

// ---------------------------------------------------------------------------
// Sağlayıcı kimliği (RiskDTO.breakdown anahtarları)
// ---------------------------------------------------------------------------

const PROVIDER_IDS: Readonly<Record<string, string>> = {
  virustotal: "virustotal",
  abuseipdb: "abuseipdb",
  shodan: "shodan",
  "alienvault otx": "otx",
  otx: "otx",
  crowdsec: "crowdsec",
  greynoise: "greynoise", // saved reports from before CrowdSec
  zerobounce: "zerobounce",
};

/** `ProviderResultDTO.name` → `RiskDTO.breakdown` anahtarı (`web/mappers.py::_BREAKDOWN_FIELDS`). */
export function providerId(name: string): string | null {
  return PROVIDER_IDS[name.trim().toLowerCase()] ?? null;
}

// ---------------------------------------------------------------------------
// Sağlayıcı durumu
// ---------------------------------------------------------------------------

export type ProviderOutcome =
  | "responded"
  | "no_record"
  | "unsupported"
  | "failed"
  /** The provider's monthly quota may be used up; not an error. */
  | "quota"
  | "unknown";

export interface ProviderStatusInfo {
  outcome: ProviderOutcome;
  /** Kısa durum etiketi (her iki görünüm). */
  label: string;
  /** Rengi tek başına bırakmayan ikon. */
  icon: string;
  /** Tailwind metin tonu. */
  tone: string;
  /** Sonucun risk değerlendirmesine katılımı. */
  participation: string;
}

const FAILED_STATUSES = new Set(["error", "timeout", "rate_limited"]);

/** `completion` tells a used-up monthly quota apart from a per-minute limit. */
export function providerStatusInfo(
  provider: ProviderResultDTO,
  completion?: CompletionDTO | null,
): ProviderStatusInfo {
  const status = provider.status.toLowerCase();
  if (status === "rate_limited" && completion?.providers?.some((p) => p.name === provider.name && isMonthlyQuota(p))) {
    return {
      outcome: "quota",
      label: "Aylık kota dolmuş olabilir",
      icon: "–",
      tone: "text-slate-300",
      participation: "Değerlendirmeye katılmadı",
    };
  }
  if (status === "success") {
    return {
      outcome: "responded",
      label: "Yanıt verdi",
      icon: "✓",
      tone: "text-risk-low",
      participation: "Değerlendirmeye katıldı",
    };
  }
  if (status === "not_found") {
    return {
      outcome: "no_record",
      label: "Kayıt yok",
      icon: "○",
      tone: "text-slate-300",
      participation: "Yanıt verdi ama kanıt yok (not found); risk score'u artırmadı",
    };
  }
  if (status === "unsupported") {
    return {
      outcome: "unsupported",
      label: "Desteklenmiyor",
      icon: "–",
      tone: "text-slate-400",
      participation: "Bu IOC type için sorgulanmadı",
    };
  }
  if (FAILED_STATUSES.has(status)) {
    return {
      outcome: "failed",
      label: failureLabel(status, provider.error),
      icon: "!",
      tone: "text-risk-medium",
      participation: "Değerlendirmeye katılmadı",
    };
  }
  return {
    outcome: "unknown",
    label: "Bilinmeyen durum",
    icon: "?",
    tone: "text-slate-400",
    participation: "Katılımı belirlenemedi",
  };
}

/**
 * Başarısızlığı gerçek veriye göre adlandırır: `rate_limited` durumu veya
 * hata metnindeki HTTP 429 kota, HTTP 401/403 erişim/izin hatasıdır.
 * Başka bir sınıflandırma uydurulmaz.
 */
function failureLabel(status: string, error: string | null | undefined): string {
  if (status === "timeout") return "Timeout";
  if (status === "rate_limited") return "Rate limit (HTTP 429)";
  const text = error ?? "";
  if (/\b429\b/.test(text)) return "Rate limit (HTTP 429)";
  if (/\b(401|403)\b/.test(text)) return "Auth hatası (HTTP 401/403)";
  return "Error";
}

// ---------------------------------------------------------------------------
// Analist alan etiketleri (ham alan adı korunur, yanında anlamı verilir)
// ---------------------------------------------------------------------------

export const FIELD_LABELS: Readonly<Record<string, string>> = {
  malicious: "Malicious engine",
  suspicious: "Suspicious engine",
  harmless: "Harmless engine",
  undetected: "Undetected engine",
  timeout: "Timeout engine",
  malicious_count: "Malicious engine sayısı",
  suspicious_count: "Suspicious engine sayısı",
  harmless_count: "Harmless engine sayısı",
  undetected_count: "Undetected engine sayısı",
  total_engines: "Karar veren engine sayısı (payda)",
  total_scans: "Toplam scan",
  no_result_engines: "Sonuç vermeyen engine (paydada değil)",
  reputation: "Community reputation",
  categories: "Categories",
  type: "Tür",
  country: "Ülke",
  country_code: "Ülke kodu",
  country_name: "Ülke",
  as_owner: "AS owner",
  asn: "ASN",
  status: "Durum",
  content_type: "Content type",
  tags: "Tags",
  title: "Page title",
  last_analysis_date: "Last analysis",
  abuse_confidence_score: "Abuse confidence score (0–100)",
  total_reports: "Toplam abuse report",
  num_distinct_users: "Report eden farklı kullanıcı",
  usage_type: "Usage type",
  is_public: "Public IP",
  is_whitelisted: "Allowlist'te",
  isp: "ISP",
  domain: "Domain",
  last_reported_at: "Last reported",
  ports: "Open ports",
  hostnames: "Hostnames",
  org: "Organization",
  os: "OS",
  vulns_count: "Bilinen CVE sayısı",
  last_update: "Last update",
  resolved_ip: "Resolved IP",
  pulse_count: "OTX pulse sayısı",
  malware_families: "Malware families",
  industries: "Hedef sektörler",
  classification: "Classification",
  // CrowdSec
  confidence: "Güven",
  background_noise: "Arka plan gürültüsü",
  background_noise_score: "Arka plan gürültüsü skoru (0–10)",
  scores_overall: "CrowdSec skorları (her biri 0–5)",
  behaviors: "Görülen davranışlar",
  classifications: "Sınıflandırmalar",
  false_positives: "Bilinen zararsız servis",
  proxy_or_vpn: "Proxy veya VPN",
  as_name: "AS adı",
  as_num: "ASN",
  noise: "Internet scanner noise",
  riot: "RIOT (bilinen yaygın servis)",
  name: "Ad",
  first_seen: "First seen",
  last_seen: "Last seen",
  sub_status: "Sub-status",
  free_email: "Free email provider",
  catchall_domain: "Catch-all domain",
  mx_found: "MX record bulundu",
  domain_age_days: "Domain age (gün)",
  smtp_provider: "SMTP provider",
  did_you_mean: "Did you mean",
  available_fields: "Dönen field'lar",
};

// ---------------------------------------------------------------------------
// Analist kısa teknik özeti
// ---------------------------------------------------------------------------

export function vtCounts(summary: Record<string, unknown>): {
  malicious: number | null;
  suspicious: number | null;
  harmless: number | null;
  undetected: number | null;
  total: number | null;
} {
  return {
    malicious: num(summary.malicious_count) ?? num(summary.malicious),
    suspicious: num(summary.suspicious_count) ?? num(summary.suspicious),
    harmless: num(summary.harmless_count) ?? num(summary.harmless),
    undetected: num(summary.undetected_count) ?? num(summary.undetected),
    total: num(summary.total_engines),
  };
}

export function analystProviderBrief(provider: ProviderResultDTO): string | null {
  const s = provider.data_summary ?? {};
  const parts: string[] = [];
  switch (providerId(provider.name)) {
    case "virustotal": {
      const vt = vtCounts(s);
      if (vt.malicious != null && vt.total != null) parts.push(`malicious ${vt.malicious}/${vt.total}`);
      if (vt.suspicious != null) parts.push(`suspicious ${vt.suspicious}`);
      break;
    }
    case "abuseipdb": {
      const score = num(s.abuse_confidence_score);
      const reports = num(s.total_reports);
      if (score != null) parts.push(`confidence ${score}/100`);
      if (reports != null) parts.push(`${reports} report`);
      break;
    }
    case "otx": {
      const pulses = num(s.pulse_count);
      if (pulses != null) parts.push(`${pulses} pulse`);
      break;
    }
    case "crowdsec": {
      const reputation = reputationLabel(s.reputation);
      const noise = levelLabel(s.background_noise);
      if (reputation) parts.push(`itibar: ${reputation}`);
      if (noise) parts.push(`arka plan gürültüsü: ${noise}`);
      break;
    }
    case "greynoise": {
      const cls = str(s.classification);
      if (cls) parts.push(`classification ${cls}`);
      const noise = bool(s.noise);
      const riot = bool(s.riot);
      if (noise != null) parts.push(`noise=${noise}`);
      if (riot != null) parts.push(`riot=${riot}`);
      break;
    }
    case "shodan": {
      const ports = Array.isArray(s.ports) ? s.ports.length : null;
      const vulns = num(s.vulns_count);
      if (ports != null) parts.push(`${ports} port`);
      if (vulns != null) parts.push(`${vulns} vuln`);
      break;
    }
    case "zerobounce": {
      const status = str(s.status);
      const sub = str(s.sub_status);
      if (status) parts.push(`status ${status}${sub ? ` (${sub})` : ""}`);
      break;
    }
    default:
      break;
  }
  if (parts.length > 0) return parts.join(" · ");
  const fieldCount = Object.keys(s).length;
  return fieldCount > 0 ? `${fieldCount} field döndü` : null;
}

// ---------------------------------------------------------------------------
// Günlük kullanıcı açıklamaları
// ---------------------------------------------------------------------------

const GREYNOISE_CLASS: Readonly<Record<string, string>> = {
  malicious: "GreyNoise classification: malicious — bu IP'yi kötü niyetli etkinlikle ilişkilendiriyor.",
  benign: "GreyNoise classification: benign — bilinen, zararsız bir scanner veya servis.",
  unknown: "GreyNoise classification: unknown — bu IP için sınıflandırma yapılmamış.",
};

const ZEROBOUNCE_STATUS: Readonly<Record<string, string>> = {
  valid: "ZeroBounce status: valid — adres email alabilir görünüyor.",
  invalid: "ZeroBounce status: invalid — adres geçersiz görünüyor.",
  "catch-all":
    "ZeroBounce status: catch-all — domain her adrese email kabul ediyor; bu adresin gerçekten var olup olmadığı doğrulanamıyor.",
  spamtrap: "ZeroBounce status: spamtrap — adres spam tuzağı olarak işaretlenmiş.",
  abuse: "ZeroBounce status: abuse — adres şikâyet veya kötüye kullanımla ilişkilendirilmiş.",
  do_not_mail: "ZeroBounce status: do_not_mail — bu adrese email gönderilmemesi öneriliyor.",
  unknown: "ZeroBounce status: unknown — adresin durumu belirlenemedi.",
};

function dated(prefix: string, value: unknown): string | null {
  const when = formatTimestamp(value);
  return when ? `${prefix}: ${when}.` : null;
}

/**
 * Günlük kullanıcının anlayacağı, alan adı içermeyen cümleler. Yalnızca
 * değeri gerçekten gelen alanlar için cümle üretilir.
 */
export function everydayProviderFacts(provider: ProviderResultDTO): string[] {
  const s = provider.data_summary ?? {};
  const facts: Array<string | null> = [];
  switch (providerId(provider.name)) {
    case "virustotal": {
      const vt = vtCounts(s);
      if (vt.malicious != null && vt.total != null) {
        facts.push(
          `${vt.total} engine'den ${vt.malicious} tanesi malicious olarak işaretledi (detection ratio ${vt.malicious}/${vt.total}).`,
        );
      }
      if (vt.suspicious != null && vt.suspicious > 0) {
        facts.push(`${vt.suspicious} engine suspicious buldu.`);
      }
      if (vt.malicious === 0 && (vt.suspicious ?? 0) === 0 && vt.total != null) {
        facts.push(
          "Hiçbir engine malicious veya suspicious bulmadı; bu tek başına güvenli olduğu anlamına gelmez.",
        );
      }
      facts.push(dated("Last analysis", s.last_analysis_date));
      break;
    }
    case "abuseipdb": {
      const score = num(s.abuse_confidence_score);
      const reports = num(s.total_reports);
      if (score != null) {
        facts.push(
          `AbuseIPDB abuse confidence score: ${score}/100 (bu raporun risk score'u değil).`,
        );
      }
      if (reports != null) {
        facts.push(
          reports > 0
            ? `Bu IP için ${reports} abuse report yapılmış.`
            : "Bu IP için abuse report yok.",
        );
      }
      if (bool(s.is_whitelisted) === true) {
        facts.push("AbuseIPDB bu IP'yi allowlist'te tutuyor.");
      }
      facts.push(dated("Last reported", s.last_reported_at));
      break;
    }
    case "otx": {
      const pulses = num(s.pulse_count);
      if (pulses != null) {
        facts.push(
          pulses > 0
            ? `AlienVault OTX'te ${pulses} threat intelligence pulse'ında geçiyor.`
            : "AlienVault OTX pulse'larında geçmiyor.",
        );
      }
      const families = stringList(s.malware_families);
      if (families.length > 0) {
        facts.push(`İlişkilendirilen malware family'leri: ${families.slice(0, 5).join(", ")}.`);
      }
      break;
    }
    case "crowdsec": {
      facts.push(...crowdsecFacts(s), dated("Last seen", s.last_seen));
      break;
    }
    case "greynoise": {
      const cls = str(s.classification);
      if (cls) facts.push(GREYNOISE_CLASS[cls.toLowerCase()] ?? null);
      if (bool(s.noise) === true) {
        facts.push("İnternet genelinde scan yapan bir kaynak olarak görülmüş (GreyNoise noise).");
      }
      if (bool(s.riot) === true) {
        facts.push("Yaygın kullanılan, bilinen bir servise ait (GreyNoise RIOT; ör. cloud veya CDN).");
      }
      facts.push(dated("Last seen", s.last_seen));
      break;
    }
    case "shodan": {
      if (Array.isArray(s.ports)) {
        facts.push(
          s.ports.length > 0
            ? `İnternete açık ${s.ports.length} port görüldü.`
            : "İnternete açık port görülmedi.",
        );
      }
      const vulns = num(s.vulns_count);
      if (vulns != null && vulns > 0) {
        facts.push(`${vulns} bilinen CVE ile ilişkili.`);
      }
      const org = str(s.org);
      if (org) facts.push(`Organization: ${org}.`);
      const resolved = str(s.resolved_ip);
      if (resolved) facts.push(`Domain'in resolve ettiği IP: ${resolved}.`);
      facts.push(dated("Last update", s.last_update));
      break;
    }
    case "zerobounce": {
      const status = str(s.status);
      if (status) facts.push(ZEROBOUNCE_STATUS[status.toLowerCase()] ?? null);
      if (bool(s.free_email) === true) facts.push("Free email provider'a ait.");
      const age = num(s.domain_age_days);
      if (age != null) facts.push(`Domain yaklaşık ${age} günlük (domain age).`);
      const suggestion = str(s.did_you_mean);
      if (suggestion) facts.push(`Olası yazım düzeltmesi (did you mean): ${suggestion}.`);
      break;
    }
    default:
      break;
  }
  return facts.filter((f): f is string => typeof f === "string" && f.length > 0);
}

/** Sağlayıcı durumunun günlük kullanıcı için anlamı ve sınırlaması. */
export function everydayOutcomeNote(outcome: ProviderOutcome): string {
  switch (outcome) {
    case "responded":
      return "Bu provider'ın yanıtı değerlendirmede kullanıldı.";
    case "no_record":
      return "Bu provider'da IOC hakkında kayıt yok (not found). Kayıt olmaması, IOC'nin temiz olduğu anlamına gelmez.";
    case "quota":
      return "Bu provider'ın aylık kotası dolmuş olabilir; bu IOC için bilgi alınamadı. Diğer provider'ların sonuçları geçerlidir.";
    case "unsupported":
      return "Bu provider bu IOC type'ı incelemiyor, bu yüzden sorgulanmadı.";
    case "failed":
      return "Bu provider'a ulaşılamadı; ne bulduğu bilinmiyor. Bu, IOC'nin temiz ya da zararlı olduğu anlamına gelmez ve diğer provider'ların sonuçlarını geçersiz kılmaz.";
    default:
      return "Bu provider'ın durumu anlaşılamadı.";
  }
}
