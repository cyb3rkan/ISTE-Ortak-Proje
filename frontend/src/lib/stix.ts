/**
 * STIX 2.1 bundle from enrichment results, built in the browser (nothing is
 * sent anywhere). One `indicator` per IOC with a STIX pattern, plus the
 * mapped MITRE ATT&CK techniques as `attack-pattern` objects linked with
 * `indicates` relationships. Pattern string literals are escaped (\ and ').
 */
import { parseTimestamp } from "@/components/report/reportLanguage";
import { normalizeRiskLevel } from "@/lib/format";
import { missingLabel } from "@/lib/completion";
import type { CompletionDTO, EnrichmentDTO } from "@/types/api";
import { verdictLevel } from "@/lib/verdict";

interface StixObject {
  type: string;
  id: string;
  [key: string]: unknown;
}

export interface StixBundle {
  type: "bundle";
  id: string;
  objects: StixObject[];
}

function uuid(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

const literal = (value: string) => `'${value.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;

/** STIX pattern for an IOC, or null when the type has no STIX mapping. */
export function stixPattern(ioc: string, iocType: string): string | null {
  const v = literal(ioc);
  switch (iocType.toLowerCase()) {
    case "ipv4": return `[ipv4-addr:value = ${v}]`;
    case "ipv6": return `[ipv6-addr:value = ${v}]`;
    case "domain": return `[domain-name:value = ${v}]`;
    case "url": return `[url:value = ${v}]`;
    case "email": return `[email-addr:value = ${v}]`;
    case "md5": return `[file:hashes.MD5 = ${v}]`;
    case "sha1": return `[file:hashes.'SHA-1' = ${v}]`;
    case "sha256": return `[file:hashes.'SHA-256' = ${v}]`;
    default: return null;
  }
}

function indicatorTypes(level: string): string[] {
  const l = normalizeRiskLevel(level);
  if (l === "CRITICAL" || l === "HIGH") return ["malicious-activity"];
  if (l === "MEDIUM") return ["anomalous-activity"];
  return ["unknown"];
}

function isoOr(value: unknown, fallback: string): string {
  // Naive server timestamps are UTC (see parseTimestamp).
  const t = typeof value === "string" ? parseTimestamp(value) : null;
  return t != null ? new Date(t).toISOString() : fallback;
}

/** Missing providers as labels, a description sentence and an `x_` property (STIX 2.1 custom property). */
function completionParts(completion: CompletionDTO | null | undefined) {
  const providers = completion?.providers ?? [];
  if (!completion || providers.length === 0) return null;
  return {
    labels: [`completion-${completion.state}`, ...providers.map((p) => `missing-${p.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`)],
    sentence: `${providers.map(missingLabel).join(", ")}.`,
    property: {
      state: completion.state,
      providers: providers.map((p) => ({ name: p.name, state: p.state, reason: p.reason })),
    },
  };
}

export function toStixBundle(results: readonly EnrichmentDTO[], now: Date = new Date()): StixBundle {
  const ts = now.toISOString();
  const objects: StixObject[] = [];
  const attackIds = new Map<string, string>();

  for (const r of results) {
    const pattern = stixPattern(r.ioc, r.ioc_type);
    if (!pattern) continue;
    const level = verdictLevel(r.risk, r.completion);
    const conf = r.risk.detection_confidence;
    const missing = completionParts(r.completion);
    const description = (r.risk.reasons ?? []).join(" ") || `Risk: ${level} (${Math.round(r.risk.score)}/100)`;
    const indicator: StixObject = {
      type: "indicator",
      spec_version: "2.1",
      id: `indicator--${uuid()}`,
      created: ts,
      modified: ts,
      name: r.ioc,
      description: missing ? `${description} ${missing.sentence}` : description,
      pattern,
      pattern_type: "stix",
      valid_from: isoOr(r.meta?.timestamp, ts),
      indicator_types: indicatorTypes(level),
      labels: [`risk-${level.toLowerCase()}`, `score-${Math.round(r.risk.score)}`, ...(missing?.labels ?? [])],
      ...(missing ? { x_ioc_enricher_completion: missing.property } : {}),
      ...(typeof conf === "number" && Number.isFinite(conf) ? { confidence: Math.round(Math.min(1, Math.max(0, conf)) * 100) } : {}),
    };
    objects.push(indicator);

    for (const t of r.mitre ?? []) {
      if (!t.technique_id) continue;
      let attackId = attackIds.get(t.technique_id);
      if (!attackId) {
        attackId = `attack-pattern--${uuid()}`;
        attackIds.set(t.technique_id, attackId);
        objects.push({
          type: "attack-pattern",
          spec_version: "2.1",
          id: attackId,
          created: ts,
          modified: ts,
          name: t.technique_name || t.technique_id,
          external_references: [{ source_name: "mitre-attack", external_id: t.technique_id }],
          ...(t.tactic ? { kill_chain_phases: [{ kill_chain_name: "mitre-attack", phase_name: t.tactic.toLowerCase().replace(/\s+/g, "-") }] } : {}),
        });
      }
      objects.push({
        type: "relationship",
        spec_version: "2.1",
        id: `relationship--${uuid()}`,
        created: ts,
        modified: ts,
        relationship_type: "indicates",
        source_ref: indicator.id,
        target_ref: attackId,
      });
    }
  }
  return { type: "bundle", id: `bundle--${uuid()}`, objects };
}
