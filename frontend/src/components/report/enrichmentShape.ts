/**
 * Kayıtlı JSON raporunun içeriğini (`ReportResponse.content`) `EnrichmentDTO`
 * olarak güvenle okumak için sınır doğrulaması.
 *
 * Backend JSON raporlarına API'nin döndürdüğü aynı allow-list görünümünü yazar
 * (`web/service.py`: `to_enrichment_dto(...).model_dump(mode="json")`). Yine de
 * dosya eski şemaya ait olabilir; şekil tutmazsa `null` döner ve çağıran taraf
 * yapılandırılmış görünümü göstermez. Eksik alan uydurulmaz: yalnızca boş
 * liste/nesne varsayılanı verilir.
 */

import type {
  AIAnalysisDTO,
  EnrichmentDTO,
  MitreTechniqueDTO,
  ProviderResultDTO,
  RiskDTO,
} from "@/types/api";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

function records(value: unknown): Array<Record<string, string>> {
  return Array.isArray(value)
    ? value.filter((v): v is Record<string, string> => isRecord(v))
    : [];
}

function asRisk(value: unknown): RiskDTO | null {
  if (!isRecord(value)) return null;
  if (typeof value.score !== "number" || !Number.isFinite(value.score)) return null;
  if (typeof value.level !== "string") return null;
  return { ...(value as unknown as RiskDTO), reasons: strings(value.reasons) };
}

function asProviders(value: unknown): ProviderResultDTO[] | null {
  if (!Array.isArray(value)) return null;
  const out: ProviderResultDTO[] = [];
  for (const item of value) {
    if (!isRecord(item) || typeof item.name !== "string" || typeof item.status !== "string") {
      return null;
    }
    out.push({
      name: item.name,
      status: item.status,
      data_summary: isRecord(item.data_summary) ? item.data_summary : {},
      error: typeof item.error === "string" ? item.error : null,
      response_time_ms: typeof item.response_time_ms === "number" ? item.response_time_ms : null,
    });
  }
  return out;
}

function asMitre(value: unknown): MitreTechniqueDTO[] {
  return Array.isArray(value)
    ? value.filter((v): v is MitreTechniqueDTO => isRecord(v))
    : [];
}

export function asAiAnalysis(value: unknown): AIAnalysisDTO | null {
  if (!isRecord(value) || typeof value.summary !== "string") return null;
  const numberOr0 = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
  return {
    ...(value as unknown as AIAnalysisDTO),
    summary: value.summary,
    analyst_note: typeof value.analyst_note === "string" ? value.analyst_note : "",
    key_findings: strings(value.key_findings),
    recommendations: strings(value.recommendations),
    why_malicious: strings(value.why_malicious),
    why_benign: strings(value.why_benign),
    tags: strings(value.tags),
    weak_signals: records(value.weak_signals),
    prioritized_recommendations: records(value.prioritized_recommendations),
    detection_confidence: numberOr0(value.detection_confidence),
    ai_confidence: numberOr0(value.ai_confidence),
    confidence: numberOr0(value.confidence),
    requires_human_review: value.requires_human_review === true,
    audit_trail: isRecord(value.audit_trail) ? value.audit_trail : null,
    source:
      value.source === "ai" || value.source === "deterministic" ? value.source : null,
  };
}

export function asEnrichmentDTO(content: unknown): EnrichmentDTO | null {
  if (!isRecord(content)) return null;
  if (typeof content.ioc !== "string" || typeof content.ioc_type !== "string") return null;
  const risk = asRisk(content.risk);
  const providers = asProviders(content.providers);
  if (!risk || !providers) return null;
  return {
    ioc: content.ioc,
    ioc_type: content.ioc_type,
    risk,
    providers,
    mitre: asMitre(content.mitre),
    ai_analysis: asAiAnalysis(content.ai_analysis),
    meta: isRecord(content.meta) ? content.meta : {},
    report_id: null,
  };
}
