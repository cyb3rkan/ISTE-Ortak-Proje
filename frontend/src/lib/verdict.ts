/**
 * What the UI shows as the verdict of a result. Every view (single, batch,
 * report, SOC, dashboard counts, exports) reads the level through here so a
 * hash or URL VirusTotal has never seen is "Bilinmiyor", not a green LOW.
 *
 * The backend decides; this only picks its answer: `risk.verdict` when
 * present, otherwise UNKNOWN for insufficient evidence (older results), else
 * the score level. No threshold of its own.
 */
import { normalizeRiskLevel } from "@/lib/format";
import { primaryMissing } from "@/lib/completion";
import type { CompletionDTO, EnrichmentDTO, RiskDTO, RiskLevel } from "@/types/api";

type RiskVerdictInput = Pick<RiskDTO, "level" | "verdict" | "evidence_status">;

/**
 * `completion`: while VirusTotal is pending or could not be completed, a LOW
 * is not settled, so it reads UNKNOWN (never a green "Düşük"). A higher level
 * stays: the sources that answered already found a risk.
 */
export function verdictLevel(
  risk: RiskVerdictInput | null | undefined,
  completion?: CompletionDTO | null,
): RiskLevel {
  if (!risk) return "UNKNOWN";
  const level = baseLevel(risk);
  if (level === "LOW" && primaryMissing(completion)) return "UNKNOWN";
  return level;
}

function baseLevel(risk: RiskVerdictInput): RiskLevel {
  if (typeof risk.verdict === "string" && risk.verdict.trim() !== "") {
    return normalizeRiskLevel(risk.verdict);
  }
  if (risk.evidence_status === "insufficient_data") return "UNKNOWN";
  return normalizeRiskLevel(risk.level);
}

/** The scorer (contradicting sources, known scanner) or the AI asked for a person: either flag. */
export function needsHumanReview(result: Pick<EnrichmentDTO, "risk" | "ai_analysis">): boolean {
  return result.risk?.requires_human_review === true || result.ai_analysis?.requires_human_review === true;
}

export type HumanReviewCause = "conflict" | "scanner" | "other";

/**
 * Why a person must look, so the plain-language copy states the real cause.
 * Read only from the backend's `risk.review_cause` (sent in every view; the
 * everyday view has no `reasons`, so reason text is never parsed):
 * - "conflict": a trusted source (CrowdSec, AbuseIPDB whitelist) contradicts
 *   VirusTotal. The backend sends this when both causes apply.
 * - "scanner": a known internet scanner (Censys, Shadowserver, Modat…).
 * - "other": the cause is not known (only the AI asked, or an older result
 *   without the field). Neutral copy: never claim a contradiction.
 * null when no review is needed.
 */
export function humanReviewCause(result: Pick<EnrichmentDTO, "risk" | "ai_analysis">): HumanReviewCause | null {
  if (!needsHumanReview(result)) return null;
  const cause = result.risk?.requires_human_review === true ? result.risk.review_cause : null;
  return cause === "scanner" || cause === "conflict" ? cause : "other";
}

/** "No known threat" may be said only when the backend says so explicitly (null = older result: no). */
export function noKnownThreat(risk: Pick<RiskDTO, "no_known_threat"> | null | undefined): boolean {
  return risk?.no_known_threat === true;
}
