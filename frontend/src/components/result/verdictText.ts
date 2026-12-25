/**
 * The plain "answer" sentence of the verdict hero (design D). No new claim is
 * generated here: the AI summary when the narrative comes from the AI, else
 * the deterministic scorer's first reason.
 */
import type { EnrichmentDTO } from "@/types/api";

const MAX_LENGTH = 280;
const NO_EVIDENCE = "Bu IOC için yeterli kanıt bulunamadı.";

function bounded(text: string): string {
  return text.length > MAX_LENGTH ? `${text.slice(0, MAX_LENGTH - 1).trimEnd()}…` : text;
}

export function verdictSentence(result: EnrichmentDTO): string {
  const ai = result.ai_analysis;
  const aiSummary = ai?.source === "ai" && typeof ai.summary === "string" ? ai.summary.trim() : "";
  if (aiSummary) return bounded(aiSummary);
  const reason = (result.risk.reasons ?? []).find((r) => typeof r === "string" && r.trim());
  return reason ? bounded(reason.trim()) : NO_EVIDENCE;
}
