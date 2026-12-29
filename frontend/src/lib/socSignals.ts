/**
 * SOC report signals — pure derivations from an EnrichmentDTO for the analyst
 * report (triage, source consensus, detection, infrastructure, threat context,
 * timeline).
 *
 * Rules:
 *  - Only fields the server sent are read; an absent field yields nothing
 *    (never an invented 0 / false).
 *  - A provider's "verdict" here is read from that provider's own signal so an
 *    analyst can see who says what. It is NOT the risk score: the score and
 *    level stay the deterministic backend values.
 *  - Values are untrusted data. They are returned as plain strings / numbers
 *    and rendered as React text, never as HTML.
 */
import { formatTimestamp, num, parseTimestamp, providerId, providerStatusInfo, str } from "@/components/report/reportLanguage";
import { crowdsecLabels, crowdsecScores, crowdsecVouches, hasCrowdsecName, levelLabel, reputationLabel } from "@/lib/crowdsec";
import type { EnrichmentDTO, ProviderResultDTO } from "@/types/api";

// ---------------------------------------------------------------------------
// Small readers
// ---------------------------------------------------------------------------

const NF = new Intl.NumberFormat("tr-TR");
const fmt = (n: number): string => NF.format(n);

function bool(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

function texts(value: unknown, limit = 30): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    const named =
      typeof item === "string"
        ? item
        : item && typeof item === "object"
          ? str((item as Record<string, unknown>).display_name) ?? str((item as Record<string, unknown>).label) ?? str((item as Record<string, unknown>).name)
          : null;
    const clean = named?.trim();
    if (clean && !out.includes(clean)) out.push(clean);
    if (out.length >= limit) break;
  }
  return out;
}

/** Epoch seconds (VirusTotal) or an ISO-ish string → epoch ms; null if unusable. */
export function toEpochMs(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) return value * 1000;
  return typeof value === "string" ? parseTimestamp(value) : null;
}

/** Provider display name → its data_summary, only when it answered successfully. */
function answered(result: EnrichmentDTO): Map<string, { name: string; s: Record<string, unknown> }> {
  const map = new Map<string, { name: string; s: Record<string, unknown> }>();
  for (const p of result.providers) {
    const id = providerId(p.name);
    if (!id || p.status.toLowerCase() !== "success") continue;
    const s = p.data_summary && typeof p.data_summary === "object" ? p.data_summary : {};
    map.set(id, { name: p.name, s });
  }
  return map;
}

// ---------------------------------------------------------------------------
// B — source consensus
// ---------------------------------------------------------------------------

export type SourceVerdict = "malicious" | "suspicious" | "clean" | "context" | "no_data" | "failed" | "unsupported";

export const VERDICT_LABEL: Readonly<Record<SourceVerdict, string>> = {
  malicious: "Kötü niyetli",
  suspicious: "Şüpheli",
  clean: "Temiz",
  context: "Bağlam",
  no_data: "Kayıt yok",
  failed: "Yanıt yok",
  unsupported: "Desteklenmiyor",
};

export interface SourceRow {
  name: string;
  id: string | null;
  verdict: SourceVerdict;
  indicator: string | null;
  /** Newest provider-side date for this IOC (epoch ms). */
  lastSeen: number | null;
  responseMs: number | null;
  /** `risk.breakdown` points; null when the provider has no score weight. */
  points: number | null;
}

function judge(id: string | null, s: Record<string, unknown>): { verdict: SourceVerdict; indicator: string | null } {
  switch (id) {
    case "virustotal": {
      const mal = num(s.malicious_count) ?? num(s.malicious);
      const sus = num(s.suspicious_count) ?? num(s.suspicious);
      const total = num(s.total_engines);
      const rep = num(s.reputation);
      const parts: string[] = [];
      if (mal != null) parts.push(total != null ? `${mal}/${total} motor malicious` : `${mal} motor malicious`);
      if (sus != null) parts.push(`${sus} suspicious`);
      if (rep != null) parts.push(`itibar ${rep < 0 ? `−${Math.abs(rep)}` : rep}`);
      const verdict: SourceVerdict =
        mal == null && sus == null ? "no_data" : (mal ?? 0) >= 3 ? "malicious" : (mal ?? 0) + (sus ?? 0) > 0 ? "suspicious" : "clean";
      return { verdict, indicator: parts.join(" · ") || null };
    }
    case "abuseipdb": {
      const score = num(s.abuse_confidence_score);
      const reports = num(s.total_reports);
      const users = num(s.num_distinct_users);
      const parts: string[] = [];
      if (score != null) parts.push(`%${score} güven`);
      if (reports != null) parts.push(`${fmt(reports)} rapor`);
      if (users != null) parts.push(`${fmt(users)} raporlayan`);
      if (bool(s.is_whitelisted) === true) parts.push("whitelist'te");
      const verdict: SourceVerdict =
        bool(s.is_whitelisted) === true ? "clean" : score == null ? "no_data" : score >= 75 ? "malicious" : score >= 25 ? "suspicious" : "clean";
      return { verdict, indicator: parts.join(" · ") || null };
    }
    case "crowdsec": {
      const reputation = str(s.reputation)?.trim().toLowerCase() ?? null;
      const services = crowdsecLabels(s.false_positives, 2);
      const noise = levelLabel(s.background_noise);
      const parts: string[] = [];
      if (reputation) parts.push(`itibar: ${reputationLabel(reputation)}`);
      if (services.length) parts.push(`bilinen servis: ${services.join(", ")}`);
      // Shown next to the reputation, never part of the verdict.
      if (noise) parts.push(`arka plan gürültüsü: ${noise}`);
      const verdict: SourceVerdict = crowdsecVouches(s)
        ? "clean"
        : reputation === "malicious" || reputation === "suspicious"
          ? reputation
          : reputation === "known"
            ? "context"
            : "no_data";
      return { verdict, indicator: parts.join(" · ") || null };
    }
    // Saved reports from before CrowdSec.
    case "greynoise": {
      const cls = str(s.classification)?.toLowerCase() ?? null;
      const riot = bool(s.riot) === true;
      const noise = bool(s.noise) === true;
      const name = str(s.actor) ?? str(s.name);
      const parts = [cls, noise ? "noise" : null, riot ? "RIOT" : null, name].filter((p): p is string => Boolean(p));
      const verdict: SourceVerdict =
        cls === "malicious" ? "malicious" : riot || cls === "benign" ? "clean" : noise ? "suspicious" : cls ? "no_data" : "no_data";
      return { verdict, indicator: parts.join(" · ") || null };
    }
    case "otx": {
      const pulses = num(s.pulse_count);
      const families = texts(s.malware_families, 3);
      const parts: string[] = [];
      if (pulses != null) parts.push(`${fmt(pulses)} pulse`);
      if (families.length) parts.push(families.join(", "));
      // Pulses are mentions, not verdicts: none means no record, never "clean".
      const verdict: SourceVerdict = pulses != null && pulses > 0 ? "suspicious" : "no_data";
      return { verdict, indicator: parts.join(" · ") || null };
    }
    case "shodan": {
      const ports = Array.isArray(s.ports) ? s.ports.length : null;
      const vulns = num(s.vulns_count);
      const parts: string[] = [];
      if (ports != null) parts.push(`${ports} port`);
      if (vulns != null) parts.push(`${vulns} CVE`);
      if (str(s.resolved_ip)) parts.push(`→ ${str(s.resolved_ip)}`);
      return { verdict: parts.length ? "context" : "no_data", indicator: parts.join(" · ") || null };
    }
    case "zerobounce": {
      const status = str(s.status)?.toLowerCase() ?? null;
      const bad = new Set(["invalid", "spamtrap", "abuse", "do_not_mail"]);
      const verdict: SourceVerdict = !status ? "no_data" : bad.has(status) ? "suspicious" : status === "valid" ? "clean" : "context";
      const sub = str(s.sub_status);
      return { verdict, indicator: status ? `status ${status}${sub ? ` (${sub})` : ""}` : null };
    }
    default:
      return { verdict: Object.keys(s).length ? "context" : "no_data", indicator: null };
  }
}

const LAST_SEEN_FIELDS = ["last_analysis_date", "last_reported_at", "last_seen", "last_update"] as const;

export function sourceRows(result: EnrichmentDTO): SourceRow[] {
  const breakdown = result.risk.breakdown ?? null;
  return result.providers.map((p: ProviderResultDTO) => {
    const id = providerId(p.name);
    const info = providerStatusInfo(p, result.completion);
    const s = p.data_summary && typeof p.data_summary === "object" ? p.data_summary : {};
    const points = id && breakdown && Number.isFinite(breakdown[id]) ? breakdown[id] : null;
    const responseMs = num(p.response_time_ms);
    if (info.outcome !== "responded") {
      const verdict: SourceVerdict =
        info.outcome === "no_record" ? "no_data" : info.outcome === "unsupported" ? "unsupported" : "failed";
      return { name: p.name, id, verdict, indicator: info.label, lastSeen: null, responseMs, points };
    }
    const { verdict, indicator } = judge(id, s);
    const seen = LAST_SEEN_FIELDS.map((f) => toEpochMs(s[f])).filter((t): t is number => t != null);
    return { name: p.name, id, verdict, indicator, lastSeen: seen.length ? Math.max(...seen) : null, responseMs, points };
  });
}

export interface Consensus {
  malicious: number;
  suspicious: number;
  clean: number;
  /** Providers that answered (with or without a record). */
  answered: number;
}

export function consensus(rows: readonly SourceRow[]): Consensus {
  const out: Consensus = { malicious: 0, suspicious: 0, clean: 0, answered: 0 };
  for (const r of rows) {
    if (r.verdict === "failed" || r.verdict === "unsupported") continue;
    out.answered += 1;
    if (r.verdict === "malicious") out.malicious += 1;
    else if (r.verdict === "suspicious") out.suspicious += 1;
    else if (r.verdict === "clean") out.clean += 1;
  }
  return out;
}

// ---------------------------------------------------------------------------
// F — observation timeline
// ---------------------------------------------------------------------------

export type TimelineKind = "first" | "last" | "scan" | "report" | "analysis";

export interface TimelineEvent {
  at: number;
  label: string;
  source: string;
  kind: TimelineKind;
}

const TIMELINE_FIELDS: ReadonlyArray<{ id: string; field: string; label: string; kind: TimelineKind }> = [
  { id: "crowdsec", field: "first_seen", label: "İlk görülme", kind: "first" },
  { id: "crowdsec", field: "last_seen", label: "Son görülme", kind: "last" },
  { id: "greynoise", field: "first_seen", label: "İlk görülme", kind: "first" },
  { id: "greynoise", field: "last_seen", label: "Son görülme", kind: "last" },
  { id: "abuseipdb", field: "last_reported_at", label: "Son abuse raporu", kind: "report" },
  { id: "shodan", field: "last_update", label: "Shodan taraması", kind: "scan" },
  { id: "virustotal", field: "last_analysis_date", label: "VirusTotal analizi", kind: "scan" },
];

export function timelineEvents(result: EnrichmentDTO): TimelineEvent[] {
  const byId = answered(result);
  const events: TimelineEvent[] = [];
  for (const t of TIMELINE_FIELDS) {
    const entry = byId.get(t.id);
    const at = entry ? toEpochMs(entry.s[t.field]) : null;
    if (entry && at != null) events.push({ at, label: t.label, source: entry.name, kind: t.kind });
  }
  const analysedAt = toEpochMs(result.meta?.timestamp);
  if (analysedAt != null) events.push({ at: analysedAt, label: "Bu analiz", source: "IOC Enricher", kind: "analysis" });
  return events.sort((a, b) => a.at - b.at);
}

/**
 * Earliest first-seen date and newest activity a provider reports. An
 * analysis, scan or report date says when a source looked, not when the
 * indicator first appeared, so it never counts as the first sighting.
 */
export function sightings(result: EnrichmentDTO): { first: TimelineEvent | null; last: TimelineEvent | null } {
  const events = timelineEvents(result);
  const active = events.filter((e) => e.kind === "last" || e.kind === "report");
  return { first: events.find((e) => e.kind === "first") ?? null, last: active.length ? active[active.length - 1] : null };
}

// ---------------------------------------------------------------------------
// D — infrastructure
// ---------------------------------------------------------------------------

export type FactStatus = "agree" | "differ" | "single" | "list";

export interface InfraFact {
  key: string;
  label: string;
  values: Array<{ value: string; sources: string[] }>;
  status: FactStatus;
}

interface FactSpec {
  key: string;
  label: string;
  /** Compare across sources (structured codes only). */
  compare?: boolean;
  list?: boolean;
  from: ReadonlyArray<[providerId: string, field: string]>;
  normalise?: (raw: string) => string;
}

function asnOf(raw: string): string {
  const digits = raw.replace(/^AS/i, "").trim();
  if (/^0+$/.test(digits)) return ""; // AS0: no network
  return /^\d+$/.test(digits) ? `AS${digits}` : raw.trim();
}

const FACTS: readonly FactSpec[] = [
  { key: "asn", label: "ASN", compare: true, normalise: asnOf, from: [["virustotal", "asn"], ["shodan", "asn"], ["crowdsec", "as_num"], ["greynoise", "asn"]] },
  { key: "org", label: "Organizasyon", from: [["virustotal", "as_owner"], ["abuseipdb", "isp"], ["shodan", "org"], ["crowdsec", "as_name"], ["greynoise", "organization"]] },
  { key: "country", label: "Ülke", compare: true, normalise: (c) => c.trim().toUpperCase(), from: [["virustotal", "country"], ["abuseipdb", "country_code"], ["shodan", "country_code"], ["otx", "country_code"], ["crowdsec", "country"], ["greynoise", "country_code"]] },
  { key: "city", label: "Şehir", from: [["shodan", "city"]] },
  { key: "usage_type", label: "Kullanım tipi", from: [["abuseipdb", "usage_type"]] },
  { key: "hostnames", label: "Hostname", list: true, from: [["abuseipdb", "hostnames"], ["shodan", "hostnames"]] },
  { key: "domains", label: "Domain", list: true, from: [["abuseipdb", "domain"], ["shodan", "domains"]] },
  { key: "resolved_ip", label: "Çözümlenen IP", from: [["shodan", "resolved_ip"]] },
  { key: "os", label: "İşletim sistemi", from: [["shodan", "os"]] },
  { key: "registrar", label: "Registrar", from: [["virustotal", "registrar"]] },
  { key: "file_type", label: "Dosya tipi", from: [["virustotal", "file_type"]] },
];

function rawValues(value: unknown): string[] {
  if (typeof value === "number" && Number.isFinite(value)) return [String(value)];
  if (typeof value === "string") return value.trim() ? [value.trim()] : [];
  return texts(value, 20);
}

export function infraFacts(result: EnrichmentDTO): InfraFact[] {
  const byId = answered(result);
  const out: InfraFact[] = [];
  for (const spec of FACTS) {
    const values: InfraFact["values"] = [];
    for (const [id, field] of spec.from) {
      const entry = byId.get(id);
      if (!entry) continue;
      for (const raw of rawValues(entry.s[field])) {
        const value = spec.normalise ? spec.normalise(raw) : raw;
        if (!value) continue;
        const same = values.find((v) => v.value.toLowerCase() === value.toLowerCase());
        if (same) {
          if (!same.sources.includes(entry.name)) same.sources.push(entry.name);
        } else {
          values.push({ value, sources: [entry.name] });
        }
      }
    }
    if (!values.length) continue;
    const sourceCount = new Set(values.flatMap((v) => v.sources)).size;
    const status: FactStatus = spec.list
      ? "list"
      : spec.compare && values.length > 1
        ? "differ"
        : spec.compare && sourceCount > 1
          ? "agree"
          : "single";
    out.push({ key: spec.key, label: spec.label, values, status });
  }
  return out;
}

export interface PortRow {
  port: number;
  transport: string | null;
  /** Product / version Shodan saw on the port. */
  service: string | null;
  /** Conventional service for the port number. */
  known: string | null;
  /** Why an analyst may care. */
  note: string | null;
}

const KNOWN_PORTS: Readonly<Record<number, [name: string, note: string | null]>> = {
  21: ["FTP", null], 22: ["SSH", null], 23: ["Telnet", "şifresiz uzaktan erişim"], 25: ["SMTP", null],
  53: ["DNS", null], 80: ["HTTP", null], 110: ["POP3", null], 143: ["IMAP", null], 443: ["HTTPS", null],
  445: ["SMB", "internete açık SMB"], 1433: ["MSSQL", "internete açık veritabanı"], 2375: ["Docker API", "kimliksiz Docker API olabilir"],
  3306: ["MySQL", "internete açık veritabanı"], 3389: ["RDP", "internete açık RDP"], 5432: ["PostgreSQL", "internete açık veritabanı"],
  5900: ["VNC", "internete açık uzak masaüstü"], 6379: ["Redis", "internete açık Redis"], 8080: ["HTTP-alt", null],
  9001: ["Tor ORPort", "Tor relay portu"], 9030: ["Tor DirPort", "Tor relay portu"], 9050: ["Tor SOCKS", "Tor proxy portu"],
  27017: ["MongoDB", "internete açık veritabanı"],
};

const MAX_PORTS = 40;

export function openPorts(result: EnrichmentDTO): PortRow[] {
  const s = answered(result).get("shodan")?.s;
  if (!s) return [];
  const rows = new Map<string, PortRow>();
  const add = (port: number, transport: string | null, service: string | null) => {
    if (!Number.isInteger(port) || port < 1 || port > 65535) return;
    const key = `${port}/${transport ?? ""}`;
    if (rows.has(key)) return;
    const known = KNOWN_PORTS[port];
    rows.set(key, { port, transport, service, known: known?.[0] ?? null, note: known?.[1] ?? null });
  };
  if (Array.isArray(s.services)) {
    for (const svc of s.services) {
      if (!svc || typeof svc !== "object") continue;
      const r = svc as Record<string, unknown>;
      const port = num(r.port);
      const product = str(r.product)?.trim();
      const version = str(r.version)?.trim();
      if (port != null) add(port, str(r.transport), product ? `${product}${version ? ` ${version}` : ""}` : null);
    }
  }
  if (rows.size === 0 && Array.isArray(s.ports)) {
    for (const p of s.ports) if (typeof p === "number") add(p, null, null);
  }
  return [...rows.values()].sort((a, b) => a.port - b.port).slice(0, MAX_PORTS);
}

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;

export function cveIds(result: EnrichmentDTO): string[] {
  const s = answered(result).get("shodan")?.s;
  if (!s || !Array.isArray(s.vulns)) return [];
  const ids = s.vulns.filter((v): v is string => typeof v === "string" && CVE_RE.test(v.trim().toUpperCase()));
  return [...new Set(ids.map((v) => v.trim().toUpperCase()))].sort().slice(0, 50);
}

// ---------------------------------------------------------------------------
// C — detection
// ---------------------------------------------------------------------------

/** AbuseIPDB's public report categories (https://www.abuseipdb.com/categories). */
const ABUSE_CATEGORIES: Readonly<Record<number, string>> = {
  1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders", 4: "DDoS Attack", 5: "FTP Brute-Force",
  6: "Ping of Death", 7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy", 10: "Web Spam", 11: "Email Spam",
  12: "Blog Spam", 13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection", 17: "Spoofing",
  18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
};

export function abuseCategoryName(id: unknown): string | null {
  return typeof id === "number" && Object.hasOwn(ABUSE_CATEGORIES, id) ? ABUSE_CATEGORIES[id] : null;
}

function categoryList(value: unknown): Array<{ id: number; name: string }> {
  if (!Array.isArray(value)) return [];
  const out: Array<{ id: number; name: string }> = [];
  for (const id of value) {
    const name = abuseCategoryName(id);
    if (name && !out.some((c) => c.id === id)) out.push({ id: id as number, name });
  }
  return out;
}

export interface AbuseDetails {
  score: number | null;
  reports: number | null;
  users: number | null;
  categories: Array<{ id: number; name: string }>;
  /** Report metadata only — report comments are free text and never shown. */
  recent: Array<{ at: number; categories: string[]; country: string | null }>;
}

export function abuseDetails(result: EnrichmentDTO): AbuseDetails | null {
  const s = answered(result).get("abuseipdb")?.s;
  if (!s) return null;
  const recent: AbuseDetails["recent"] = [];
  if (Array.isArray(s.recent_reports)) {
    for (const r of s.recent_reports.slice(0, 10)) {
      if (!r || typeof r !== "object") continue;
      const rr = r as Record<string, unknown>;
      const at = toEpochMs(rr.reported_at);
      if (at == null) continue;
      const country = str(rr.reporter_country);
      recent.push({ at, categories: categoryList(rr.categories).map((c) => c.name), country: country ? country.toUpperCase() : null });
    }
  }
  return {
    score: num(s.abuse_confidence_score),
    reports: num(s.total_reports),
    users: num(s.num_distinct_users),
    categories: categoryList(s.categories),
    recent,
  };
}

export interface VtDetails {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total: number | null;
  reputation: number | null;
  lastAnalysis: number | null;
}

export function vtDetails(result: EnrichmentDTO): VtDetails | null {
  const s = answered(result).get("virustotal")?.s;
  if (!s) return null;
  const malicious = num(s.malicious_count) ?? num(s.malicious);
  if (malicious == null) return null;
  return {
    malicious,
    suspicious: num(s.suspicious_count) ?? num(s.suspicious) ?? 0,
    harmless: num(s.harmless_count) ?? num(s.harmless) ?? 0,
    undetected: num(s.undetected_count) ?? num(s.undetected) ?? 0,
    total: num(s.total_engines),
    reputation: num(s.reputation),
    lastAnalysis: toEpochMs(s.last_analysis_date),
  };
}

// ---------------------------------------------------------------------------
// E — threat context, tags, badges
// ---------------------------------------------------------------------------

export interface ThreatContext {
  crowdsec: {
    /** Turkish labels; null when CrowdSec did not report the field. */
    reputation: string | null;
    confidence: string | null;
    noise: string | null;
    noiseScore: number | null;
    scores: string | null;
    /** null: not known (not "no"). */
    proxyOrVpn: boolean | null;
    falsePositives: string[];
    behaviors: string[];
    classifications: string[];
  } | null;
  /** Saved reports from before CrowdSec. */
  greynoise: {
    classification: string | null;
    actor: string | null;
    category: string | null;
    noise: boolean | null;
    riot: boolean | null;
    tor: boolean | null;
    vpn: boolean | null;
    tags: string[];
  } | null;
  otx: {
    pulses: number | null;
    malwareFamilies: string[];
    industries: string[];
    pulseRefs: Array<{ name: string; author: string | null }>;
  } | null;
}

export function threatContext(result: EnrichmentDTO): ThreatContext {
  const byId = answered(result);
  const cs = byId.get("crowdsec")?.s;
  const gn = byId.get("greynoise")?.s;
  const otx = byId.get("otx")?.s;
  const refs: Array<{ name: string; author: string | null }> = [];
  if (otx && Array.isArray(otx.pulse_references)) {
    for (const r of otx.pulse_references.slice(0, 10)) {
      if (!r || typeof r !== "object") continue;
      const name = str((r as Record<string, unknown>).name);
      if (name) refs.push({ name, author: str((r as Record<string, unknown>).author) });
    }
  }
  return {
    crowdsec: cs
      ? {
          reputation: reputationLabel(cs.reputation),
          confidence: levelLabel(cs.confidence),
          noise: levelLabel(cs.background_noise),
          noiseScore: num(cs.background_noise_score),
          scores: crowdsecScores(cs.scores_overall),
          proxyOrVpn: bool(cs.proxy_or_vpn),
          falsePositives: crowdsecLabels(cs.false_positives, 10),
          behaviors: crowdsecLabels(cs.behaviors, 20),
          classifications: crowdsecLabels(cs.classifications, 20),
        }
      : null,
    greynoise: gn
      ? {
          classification: str(gn.classification),
          actor: str(gn.actor) ?? str(gn.name),
          category: str(gn.category),
          noise: bool(gn.noise),
          riot: bool(gn.riot),
          tor: bool(gn.tor),
          vpn: bool(gn.vpn),
          tags: texts(gn.tags, 20),
        }
      : null,
    otx: otx
      ? { pulses: num(otx.pulse_count), malwareFamilies: texts(otx.malware_families, 15), industries: texts(otx.industries, 15), pulseRefs: refs }
      : null,
  };
}

const TAG_FIELDS: ReadonlyArray<[providerId: string, field: string]> = [
  ["virustotal", "tags"], ["shodan", "tags"], ["otx", "tags"],
  ["crowdsec", "behaviors"], ["crowdsec", "classifications"], ["greynoise", "tags"],
];

export function mergedTags(result: EnrichmentDTO): Array<{ tag: string; sources: string[] }> {
  const byId = answered(result);
  const tags = new Map<string, string[]>();
  for (const [id, field] of TAG_FIELDS) {
    const entry = byId.get(id);
    if (!entry) continue;
    for (const raw of texts(entry.s[field], 30)) {
      const tag = raw.toLowerCase();
      const sources = tags.get(tag) ?? [];
      if (!sources.includes(entry.name)) sources.push(entry.name);
      tags.set(tag, sources);
    }
  }
  return [...tags.entries()]
    .map(([tag, sources]) => ({ tag, sources }))
    .sort((a, b) => b.sources.length - a.sources.length || a.tag.localeCompare(b.tag, "tr"))
    .slice(0, 30);
}

export type BadgeTone = "danger" | "warn" | "info";

export interface ContextBadge {
  label: string;
  tone: BadgeTone;
}

export function contextBadges(result: EnrichmentDTO): ContextBadge[] {
  const byId = answered(result);
  const abuse = byId.get("abuseipdb")?.s;
  const cs = byId.get("crowdsec")?.s;
  const gn = byId.get("greynoise")?.s;
  const out: ContextBadge[] = [];
  // Only a source that lists exit nodes can say so, and only of an IP. A "tor"
  // tag (OTX, VirusTotal) may just mean "mentioned together with Tor".
  const isIp = ["ip", "ipv4", "ipv6"].includes(result.ioc_type.toLowerCase());
  const isTor = isIp && (
    bool(abuse?.is_tor) === true ||
    hasCrowdsecName(cs?.classifications, "proxy:tor") ||
    bool(gn?.tor) === true // reports saved before CrowdSec replaced GreyNoise
  );
  if (isTor) out.push({ label: "Tor çıkış düğümü", tone: "warn" });
  if (cs) {
    const reputation = str(cs.reputation)?.trim().toLowerCase();
    if (crowdsecVouches(cs)) out.push({ label: "CrowdSec: bilinen zararsız servis", tone: "info" });
    else if (reputation === "malicious") out.push({ label: "CrowdSec: Zararlı", tone: "danger" });
    else if (reputation === "suspicious") out.push({ label: "CrowdSec: Şüpheli", tone: "warn" });
    // Noise is context, not a finding: always the neutral tone.
    const noise = str(cs.background_noise)?.trim().toLowerCase();
    if (noise === "high" || noise === "medium") out.push({ label: `Arka plan gürültüsü: ${levelLabel(noise)}`, tone: "info" });
    if (hasCrowdsecName(cs.classifications, "proxy:vpn")) out.push({ label: "VPN", tone: "warn" });
    else if (bool(cs.proxy_or_vpn) === true && !isTor) out.push({ label: "Proxy veya VPN", tone: "warn" });
  }
  if (str(gn?.classification)?.toLowerCase() === "malicious") out.push({ label: "GreyNoise: malicious", tone: "danger" });
  if (bool(gn?.noise) === true) out.push({ label: "Internet scanner", tone: "warn" });
  if (bool(gn?.riot) === true) out.push({ label: "Bilinen iyi servis (RIOT)", tone: "info" });
  if (bool(gn?.vpn) === true) out.push({ label: "VPN", tone: "warn" });
  const whitelisted = bool(abuse?.is_whitelisted);
  if (whitelisted != null) out.push({ label: whitelisted ? "AbuseIPDB whitelist'inde" : "AbuseIPDB whitelist'inde değil", tone: "info" });
  const usage = str(abuse?.usage_type);
  if (usage) out.push({ label: `Kullanım: ${usage}`, tone: "info" });
  const cves = cveIds(result).length || (num(byId.get("shodan")?.s.vulns_count) ?? 0);
  if (cves > 0) out.push({ label: `${cves} CVE`, tone: "warn" });
  if (result.risk.is_known_test_file) {
    out.push({ label: `Test dosyası${result.risk.test_file_family ? ` (${result.risk.test_file_family})` : ""}`, tone: "info" });
  }
  return out;
}

/** Short date for compact cells; null when unusable. */
export function shortDate(ms: number | null): string | null {
  return ms == null ? null : formatTimestamp(ms / 1000);
}
