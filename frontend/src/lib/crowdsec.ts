/**
 * CrowdSec CTI values as the report shows them, and its monthly quota.
 *
 * SOURCE: docs/tr/providers/crowdsec-api-contract.md and CrowdSec's taxonomy
 * (https://docs.crowdsec.net/u/cti_api/taxonomy/cti_object). Pure readers:
 * nothing here changes a score, and an absent field stays unknown (null).
 *
 * Background noise says how loud an IP is on the internet, not that it is
 * malicious; it is always worded apart from the reputation.
 */
import { detectIocKind } from "@/lib/iocKind";
import type { IocType } from "@/types/api";

/** CrowdSec's free (Community) key: requests per month. */
export const CROWDSEC_FREE_MONTHLY_QUERIES = 120;

/** A batch with more IPs than this says how many queries it can use. */
export const CROWDSEC_BATCH_NOTICE_OVER = 20;

const REPUTATION_LABEL: Readonly<Record<string, string>> = {
  malicious: "Zararlı",
  suspicious: "Şüpheli",
  known: "Biliniyor",
  safe: "Güvenli",
  benign: "Zararsız",
  unknown: "Bilinmiyor",
};

const REPUTATION_MEANING: Readonly<Record<string, string>> = {
  malicious: "CrowdSec topluluğu bu IP'yi saldırgan davranışlarla ilişkilendiriyor.",
  suspicious: "bildirimler var ama zararlı demek için yeterli değil.",
  known: "CrowdSec bu IP'yi tanıyor ama hüküm vermiyor; bu, güvenli demek değildir.",
  safe: "CrowdSec bu IP'yi güvenilir bir servis olarak tanıyor.",
  benign: "bilinen, tehlikeli olmayan bir kuruma ait (ör. internet tarayıcısı).",
  unknown: "CrowdSec'in bu IP için güncel bir hükmü yok; bu, temiz olduğu anlamına gelmez.",
};

const LEVEL_LABEL: Readonly<Record<string, string>> = {
  high: "Yüksek",
  medium: "Orta",
  low: "Düşük",
  none: "Yok",
};

export const NOISE_IS_NOT_A_VERDICT = "tek başına zararlı kararı değildir";

function key(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim().toLowerCase() : null;
}

/** Turkish label; an undocumented value is shown as it came. */
function labelOf(map: Readonly<Record<string, string>>, value: unknown): string | null {
  const k = key(value);
  if (k === null) return null;
  return Object.hasOwn(map, k) ? map[k] : String(value).trim();
}

export const reputationLabel = (value: unknown): string | null => labelOf(REPUTATION_LABEL, value);
export const levelLabel = (value: unknown): string | null => labelOf(LEVEL_LABEL, value);

/** `[{name, label}]` → readable names (the label, else the name). */
export function crowdsecLabels(value: unknown, limit = 30): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const { label, name } = item as Record<string, unknown>;
    const text = [label, name].find((v): v is string => typeof v === "string" && v.trim() !== "")?.trim();
    if (text && !out.includes(text)) out.push(text);
    if (out.length >= limit) break;
  }
  return out;
}

/** Does a `[{name, label}]` list hold this taxonomy name (e.g. "proxy:tor")? */
export function hasCrowdsecName(value: unknown, name: string): boolean {
  return Array.isArray(value) && value.some((i) => i && typeof i === "object" && key((i as Record<string, unknown>).name) === name);
}

/** CrowdSec calls the IP harmless (same rule as the backend's `crowdsec_vouches`). */
export function crowdsecVouches(s: Record<string, unknown>): boolean {
  const reputation = key(s.reputation);
  return reputation === "safe" || reputation === "benign" || (Array.isArray(s.false_positives) && s.false_positives.length > 0);
}

/** Plain sentences for the everyday report, most important first. */
export function crowdsecFacts(s: Record<string, unknown>): string[] {
  const facts: string[] = [];
  const services = crowdsecLabels(s.false_positives, 3);
  if (services.length) facts.push(`CrowdSec'e göre bilinen zararsız bir servise ait: ${services.join(", ")}.`);
  const reputation = key(s.reputation);
  if (reputation) {
    const meaning = Object.hasOwn(REPUTATION_MEANING, reputation) ? REPUTATION_MEANING[reputation] : null;
    facts.push(`CrowdSec itibarı: ${reputationLabel(reputation)}${meaning ? ` — ${meaning}` : "."}`);
  }
  const noise = key(s.background_noise);
  if (noise === "none") facts.push("Arka plan gürültüsü: Yok.");
  else if (noise) {
    facts.push(
      `Arka plan gürültüsü: ${levelLabel(noise)} — internet genelindeki, hedef seçmeyen etkinliğin yoğunluğu; ${NOISE_IS_NOT_A_VERDICT}.`,
    );
  }
  return facts;
}

const SCORE_LABEL: ReadonlyArray<[field: string, label: string]> = [
  ["total", "toplam"], ["aggressiveness", "saldırganlık"], ["threat", "tehdit"], ["trust", "güven"], ["anomaly", "anomali"],
];

/** "toplam 4 · saldırganlık 5 · …" (each 0–5); null when nothing was scored. */
export function crowdsecScores(value: unknown): string | null {
  if (!value || typeof value !== "object") return null;
  const scores = value as Record<string, unknown>;
  const parts = SCORE_LABEL.filter(([f]) => typeof scores[f] === "number").map(([f, label]) => `${label} ${scores[f]}`);
  return parts.length ? parts.join(" · ") : null;
}

/** Readable form of a structured CrowdSec field in the analyst's field list; null = show it as it came. */
export function crowdsecFieldText(field: string, value: unknown): string | null {
  switch (field) {
    case "behaviors":
    case "classifications":
    case "false_positives":
      return Array.isArray(value) ? crowdsecLabels(value).join(", ") || "yok" : null;
    case "scores_overall":
      return crowdsecScores(value);
    default:
      return null;
  }
}

/** Meaning shown under a raw CrowdSec field; null = the common field label. */
export function crowdsecFieldNote(field: string, value: unknown): string | null {
  switch (field) {
    case "reputation":
      return `İtibar: ${reputationLabel(value) ?? "bildirilmedi"}`;
    case "confidence":
      return `Güven: ${levelLabel(value) ?? "bildirilmedi"}`;
    case "background_noise":
      return `Arka plan gürültüsü: ${levelLabel(value) ?? "bildirilmedi"} (${NOISE_IS_NOT_A_VERDICT})`;
    default:
      return null;
  }
}

/** CrowdSec requests a batch can use: one per IP, none for other IOC types. */
export function crowdsecQueryCount(iocs: readonly string[], iocType: IocType = "auto"): number {
  return iocs.filter((ioc) => {
    const kind = detectIocKind(ioc);
    return (kind === "ipv4" || kind === "ipv6") && (iocType === "auto" || iocType === kind);
  }).length;
}
