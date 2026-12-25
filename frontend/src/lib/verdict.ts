/**
 * What the UI shows as the verdict of a result. Every view (single, batch,
 * report, SOC, dashboard counts, exports) reads the level through here so a
 * hash VirusTotal has never seen is "Bilinmiyor", not a green LOW.
 *
 * The backend decides; this only picks its answer: `risk.verdict` when
 * present, otherwise UNKNOWN for insufficient evidence (older results), else
 * the score level. No threshold of its own.
 */
import { normalizeRiskLevel } from "@/lib/format";
import type { EnrichmentDTO, RiskDTO, RiskLevel } from "@/types/api";

type RiskVerdictInput = Pick<RiskDTO, "level" | "verdict" | "evidence_status">;

export function verdictLevel(risk: RiskVerdictInput | null | undefined): RiskLevel {
  if (!risk) return "UNKNOWN";
  if (typeof risk.verdict === "string" && risk.verdict.trim() !== "") {
    return normalizeRiskLevel(risk.verdict);
  }
  if (risk.evidence_status === "insufficient_data") return "UNKNOWN";
  return normalizeRiskLevel(risk.level);
}

/** Sources contradict each other or the AI asked for a person: the scorer's flag OR the AI's. */
export function needsHumanReview(result: Pick<EnrichmentDTO, "risk" | "ai_analysis">): boolean {
  return result.risk?.requires_human_review === true || result.ai_analysis?.requires_human_review === true;
}

/** "No known threat" may be said only when the backend says so explicitly (null = older result: no). */
export function noKnownThreat(risk: Pick<RiskDTO, "no_known_threat"> | null | undefined): boolean {
  return risk?.no_known_threat === true;
}
