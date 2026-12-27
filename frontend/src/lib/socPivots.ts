/**
 * SOC pivots: defanged copies, links to the providers' own pages, in-app pivot
 * targets and a ticket-ready triage note.
 *
 * External links go only to fixed https bases of services this app already
 * queries, with the indicator URL-encoded as one path segment. Email
 * addresses are never put in an external link (personal data).
 */
import { detectIocKind } from "@/lib/iocKind";
import type { IocKind } from "@/lib/iocKind";
import { parseTimestamp } from "@/components/report/reportLanguage";
import { consensus, infraFacts, shortDate, sightings, sourceRows, VERDICT_LABEL } from "@/lib/socSignals";
import type { EnrichmentDTO } from "@/types/api";
import { verdictLevel } from "@/lib/verdict";

type Family = "ip" | "domain" | "url" | "hash" | "email" | "other";

function familyOf(iocType: string, ioc: string): Family {
  const t = iocType.toLowerCase();
  if (t === "ipv4" || t === "ipv6" || t === "ip") return "ip";
  if (t === "domain") return "domain";
  if (t === "url") return "url";
  if (t === "email") return "email";
  if (["md5", "sha1", "sha256", "hash"].includes(t)) return "hash";
  const kind = detectIocKind(ioc);
  if (kind === "ipv4" || kind === "ipv6") return "ip";
  if (kind === "md5" || kind === "sha1" || kind === "sha256") return "hash";
  return kind ? (kind as Family) : "other";
}

const lastDot = (host: string): string => {
  const i = host.lastIndexOf(".");
  return i < 0 ? host : `${host.slice(0, i)}[.]${host.slice(i + 1)}`;
};

/** Defang for tickets and chat: the copy is no longer a clickable / resolvable indicator. */
export function defang(ioc: string, iocType: string): string {
  const value = ioc.trim();
  switch (familyOf(iocType, value)) {
    case "ip":
      return value.includes(":") ? value.replace(":", "[:]") : lastDot(value);
    case "domain":
      return lastDot(value);
    case "email": {
      const at = value.lastIndexOf("@");
      return at < 0 ? value : `${value.slice(0, at)}[@]${lastDot(value.slice(at + 1))}`;
    }
    case "url": {
      const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/is.exec(value);
      if (!m) return value.replace(/\./g, "[.]");
      const scheme = m[1].toLowerCase().replace(/^http/, "hxxp");
      return `${scheme}://${lastDot(m[2])}${m[3]}`;
    }
    default:
      return value;
  }
}

export interface ExternalLink {
  name: string;
  href: string;
}

export function externalLinks(ioc: string, iocType: string): ExternalLink[] {
  const value = ioc.trim();
  if (!value) return [];
  const e = encodeURIComponent(value);
  switch (familyOf(iocType, value)) {
    case "ip":
      return [
        { name: "VirusTotal", href: `https://www.virustotal.com/gui/ip-address/${e}` },
        { name: "AbuseIPDB", href: `https://www.abuseipdb.com/check/${e}` },
        { name: "Shodan", href: `https://www.shodan.io/host/${e}` },
        { name: "AlienVault OTX", href: `https://otx.alienvault.com/indicator/ip/${e}` },
        { name: "GreyNoise", href: `https://viz.greynoise.io/ip/${e}` },
      ];
    case "domain":
      return [
        { name: "VirusTotal", href: `https://www.virustotal.com/gui/domain/${e}` },
        { name: "Shodan", href: `https://www.shodan.io/domain/${e}` },
        { name: "AlienVault OTX", href: `https://otx.alienvault.com/indicator/domain/${e}` },
      ];
    case "url":
      return [
        { name: "VirusTotal", href: `https://www.virustotal.com/gui/search/${e}` },
        { name: "AlienVault OTX", href: `https://otx.alienvault.com/indicator/url/${e}` },
      ];
    case "hash":
      return [
        { name: "VirusTotal", href: `https://www.virustotal.com/gui/file/${e}` },
        { name: "AlienVault OTX", href: `https://otx.alienvault.com/indicator/file/${e}` },
      ];
    default:
      return [];
  }
}

export interface PivotTarget {
  value: string;
  kind: IocKind;
  /** Where it came from, e.g. "Hostname". */
  source: string;
}

const PIVOT_FACTS: ReadonlyArray<[key: string, label: string]> = [
  ["hostnames", "Hostname"],
  ["domains", "Domain"],
  ["resolved_ip", "Çözümlenen IP"],
];

const HASH_FIELDS: ReadonlyArray<[field: string, label: string]> = [
  ["md5", "MD5"],
  ["sha1", "SHA1"],
  ["sha256", "SHA256"],
];

const MAX_PIVOTS = 8;

/** Related indicators the analyst can analyse next in this app. */
export function pivotTargets(result: EnrichmentDTO): PivotTarget[] {
  const self = result.ioc.trim().toLowerCase();
  const out: PivotTarget[] = [];
  const add = (raw: string, source: string) => {
    const value = raw.trim();
    const kind = detectIocKind(value);
    if (!kind || value.toLowerCase() === self || out.some((p) => p.value.toLowerCase() === value.toLowerCase())) return;
    out.push({ value, kind, source });
  };
  const facts = infraFacts(result);
  for (const [key, label] of PIVOT_FACTS) {
    for (const v of facts.find((f) => f.key === key)?.values ?? []) add(v.value, label);
  }
  const vt = result.providers.find((p) => p.name.toLowerCase() === "virustotal" && p.status.toLowerCase() === "success");
  for (const [field, label] of HASH_FIELDS) {
    const value = vt?.data_summary?.[field];
    if (typeof value === "string") add(value, label);
  }
  return out.slice(0, MAX_PIVOTS);
}

// ---------------------------------------------------------------------------
// Triage note
// ---------------------------------------------------------------------------

const EVIDENCE_LABEL: Readonly<Record<string, string>> = {
  complete: "tam",
  partial: "kısmi",
  insufficient_data: "yetersiz veri",
};

/** Provider text is untrusted: one line, Markdown control characters escaped. */
function plain(value: unknown): string {
  const text = typeof value === "string" ? value : typeof value === "number" ? String(value) : "";
  return text
    .replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]+/g, " ")
    .replace(/[\\`*[\]()<>#|]/g, "\\$&")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 300);
}

/** Ticket-ready Markdown summary of the report; the indicator is defanged everywhere. */
export function triageNote(result: EnrichmentDTO): string {
  const { risk, meta } = result;
  const rows = sourceRows(result);
  const agreed = consensus(rows);
  const seen = sightings(result);
  const facts = infraFacts(result);
  const safeIoc = defang(result.ioc, result.ioc_type);
  const lines: string[] = [];

  lines.push(`## IOC triajı: ${safeIoc} (${plain(result.ioc_type)})`, "");
  const confidence =
    risk.detection_confidence != null && Number.isFinite(risk.detection_confidence)
      ? ` · detection confidence %${Math.round(risk.detection_confidence * 100)}`
      : "";
  lines.push(`- Risk: ${Math.round(risk.score)}/100 (${verdictLevel(risk, result.completion)})${confidence}`);
  const cov = risk.provider_coverage;
  const coverage = risk.evidence_status
    ? `${EVIDENCE_LABEL[risk.evidence_status] ?? plain(risk.evidence_status)}${cov && Number.isFinite(cov.responded) && Number.isFinite(cov.queried) ? ` (${cov.responded}/${cov.queried})` : ""}`
    : null;
  lines.push(
    `- ${coverage ? `Kapsam: ${coverage} · ` : ""}Kaynak mutabakatı: ${agreed.malicious}/${agreed.answered} kötü niyetli, ${agreed.suspicious} şüpheli`,
  );
  const first = seen.first ? `İlk görülme: ${shortDate(seen.first.at)} (${plain(seen.first.source)})` : null;
  const last = seen.last ? `Son aktivite: ${shortDate(seen.last.at)} (${plain(seen.last.source)})` : null;
  if (first || last) lines.push(`- ${[first, last].filter(Boolean).join(" · ")}`);
  const infra = ["asn", "org", "country"]
    .map((key) => facts.find((f) => f.key === key)?.values.map((v) => plain(v.value)).join(" / "))
    .filter(Boolean);
  if (infra.length) lines.push(`- Altyapı: ${infra.join(" · ")}`);

  lines.push("", "### Kaynaklar");
  for (const r of rows) {
    lines.push(`- ${plain(r.name)}: ${VERDICT_LABEL[r.verdict]}${r.indicator ? ` — ${plain(r.indicator)}` : ""}`);
  }

  if (result.mitre.length) {
    lines.push("", "### MITRE ATT&CK");
    for (const t of result.mitre.slice(0, 15)) {
      const id = plain(t.technique_id);
      const name = plain(t.technique_name);
      const tactic = plain(t.tactic);
      lines.push(`- ${[id, name].filter(Boolean).join(" ")}${tactic ? ` (${tactic})` : ""}`);
    }
  }

  if (risk.reasons.length) {
    lines.push("", "### Bulgular");
    for (const reason of risk.reasons.slice(0, 10)) lines.push(`- ${plain(reason)}`);
  }

  const when = shortDate(typeof meta?.timestamp === "string" ? parseTimestamp(meta.timestamp) : null);
  const requestId = typeof meta?.request_id === "string" ? plain(meta.request_id) : null;
  const footer = [when ? `Analiz: ${when}` : null, requestId ? `request_id: ${requestId}` : null].filter(Boolean);
  if (footer.length) lines.push("", footer.join(" · "));

  // Provider text may repeat the raw indicator; keep the whole note defanged.
  const raw = result.ioc.trim();
  const note = lines.join("\n");
  return raw ? note.split(raw).join(safeIoc) : note;
}
