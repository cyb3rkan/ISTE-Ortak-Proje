/**
 * Numbers behind the dashboard. Pure functions over data the browser already
 * holds: this tab's analysis log (lib/analysisLog) and the account's own
 * verified provider keys (strict own-key mode). Nothing is fetched here.
 */
import type { AnalysisLog } from "@/lib/analysisLog";
import { normalizeRiskLevel } from "@/lib/format";
import { PROVIDERS } from "@/lib/providerCatalog";
import type { ProviderId } from "@/lib/providerCatalog";
import { PROVIDER_WEIGHTS } from "@/lib/providerWeights";

export type LevelKey = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export interface TabSummary {
  /** Analyses run in this tab (every run counts, re-runs too). */
  analyses: number;
  /** Distinct indicators in the log. */
  indicators: number;
  byLevel: Record<LevelKey, number>;
  /** High and critical indicators. */
  attention: number;
  /** Cache hits as a whole percentage of the analyses, or null before the first one. */
  hitRate: number | null;
  /** Provider queries the cache hits spared. */
  saved: number;
}

const LEVELS: readonly LevelKey[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

function levelKey(level: string): LevelKey {
  const normalized = normalizeRiskLevel(level);
  return (LEVELS as readonly string[]).includes(normalized) ? (normalized as LevelKey) : "UNKNOWN";
}

export function tabSummary(log: AnalysisLog): TabSummary {
  const byLevel: Record<LevelKey, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  for (const entry of log.entries) byLevel[levelKey(entry.level)] += 1;
  const { analyses, hits, saved } = log.counts;
  return {
    analyses,
    indicators: log.entries.length,
    byLevel,
    attention: byLevel.CRITICAL + byLevel.HIGH,
    hitRate: analyses > 0 ? Math.round((Math.min(hits, analyses) / analyses) * 100) : null,
    saved,
  };
}

export interface KeyCoverage {
  verified: number;
  total: number;
  /** Highest score the verified providers can reach together (weights total 100). */
  maxScore: number;
  /** The missing provider that would add the most, or null when all are covered. */
  next: { id: ProviderId; name: string; weight: number } | null;
}

export function keyCoverage(verifiedIds: readonly string[]): KeyCoverage {
  const verified = new Set(
    verifiedIds.filter((id): id is ProviderId => PROVIDERS.some((p) => p.id === id)),
  );
  const maxScore = [...verified].reduce((sum, id) => sum + PROVIDER_WEIGHTS[id], 0);
  const missing = PROVIDERS.filter((p) => !verified.has(p.id)).sort(
    (a, b) => PROVIDER_WEIGHTS[b.id] - PROVIDER_WEIGHTS[a.id],
  );
  const best = missing[0];
  return {
    verified: verified.size,
    total: PROVIDERS.length,
    maxScore,
    next: best ? { id: best.id, name: best.name, weight: PROVIDER_WEIGHTS[best.id] } : null,
  };
}
