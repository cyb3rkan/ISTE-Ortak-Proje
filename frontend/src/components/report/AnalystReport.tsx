/**
 * Analist / SOC raporu — mevcut API'den gelen tüm teknik içerik.
 *
 * Sıra: SOC özeti → deterministik risk değerlendirmesi (+ kural tabanlı özet)
 * → sağlayıcılar → MITRE ATT&CK → AI yorumu. AI katmanı skoru değiştirmez ve
 * `ai_analysis.source` alanına göre etiketlenir.
 */

import { Link } from "react-router";

import { Card } from "@/components/common/Card";
import { CopyButton } from "@/components/common/CopyButton";
import { AIAnalysisPanel } from "@/components/enrich/AIAnalysisPanel";
import { ProviderResults } from "@/components/enrich/ProviderResults";
import { RiskSummaryCard } from "@/components/enrich/RiskSummaryCard";
import { MitreMatrix } from "@/components/mitre/MitreMatrix";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { revealInvisible, toDisplayString } from "@/lib/safeRender";
import type { AIAnalysisDTO, EnrichmentDTO } from "@/types/api";

const EVIDENCE_STATUS_LABEL: Readonly<Record<string, string>> = {
  complete: "tam",
  partial: "kısmi",
  insufficient_data: "yetersiz veri",
};

function aiState(analysis: AIAnalysisDTO | null | undefined): string {
  if (!analysis) return "yok";
  if (analysis.source === "ai") return "AI anlatısı";
  if (analysis.source === "deterministic") return "kullanılamadı (kural tabanlı özet)";
  return "kaynak bildirilmedi";
}

function SocSummary({ result }: { result: EnrichmentDTO }) {
  const { risk, meta } = result;
  const requestId = typeof meta?.request_id === "string" ? meta.request_id : null;
  const fromCache = meta?.from_cache === true;
  const coverage = risk.provider_coverage;
  const pct =
    risk.detection_confidence != null && Number.isFinite(risk.detection_confidence)
      ? `${Math.round(risk.detection_confidence * 100)}%`
      : "—";
  const coverageText = risk.evidence_status
    ? `${EVIDENCE_STATUS_LABEL[risk.evidence_status] ?? risk.evidence_status}${
        coverage && Number.isFinite(coverage.responded) && Number.isFinite(coverage.queried)
          ? ` (${coverage.responded}/${coverage.queried})`
          : ""
      }`
    : "bildirilmedi";

  const facts: Array<{ label: string; value: string }> = [
    { label: "Risk score", value: `${Math.round(risk.score)}/100` },
    { label: "Detection confidence", value: pct },
    { label: "Coverage", value: coverageText },
    { label: "MITRE ATT&CK", value: `${result.mitre.length} eşleşme` },
    { label: "AI", value: aiState(result.ai_analysis) },
  ];

  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs uppercase tracking-wide text-slate-500">
            Indicator · {result.ioc_type}
          </p>
          <p className="mt-0.5 break-all font-mono text-lg text-slate-100">
            {/* Bidi/kontrol karakterleri görünür işaretlere çevrilir; kopyalanan değer ham kalır. */}
            {revealInvisible(result.ioc)}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {fromCache ? (
            <span className="rounded-sm bg-slate-700/40 px-2 py-0.5 text-xs text-slate-400">
              cache'den
            </span>
          ) : null}
          <CopyButton value={result.ioc} label="IOC Kopyala" />
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2" data-testid="soc-summary">
        <RiskLevelBadge level={risk.level} size="sm" />
        {facts.map((fact) => (
          <span
            key={fact.label}
            className="rounded-sm border border-surface-border bg-surface px-2 py-0.5 text-xs text-slate-300"
          >
            <span className="text-slate-500">{fact.label}: </span>
            <span className="font-mono">{fact.value}</span>
          </span>
        ))}
      </div>

      {requestId ? (
        <p className="mt-2 break-all font-mono text-xs text-slate-600">
          request_id: {toDisplayString(requestId)}
        </p>
      ) : null}
    </Card>
  );
}

function AnalystAiSection({ analysis }: { analysis: AIAnalysisDTO | null | undefined }) {
  if (!analysis) {
    return (
      <p
        role="status"
        data-testid="analyst-ai-unavailable"
        className="rounded-md border border-surface-border bg-surface-raised px-4 py-3 text-xs text-slate-400"
      >
        Bu analiz için AI yorumu yok; deterministik değerlendirme eksiksizdir.
      </p>
    );
  }
  if (analysis.source === "deterministic") {
    return (
      <p
        role="status"
        data-testid="analyst-ai-unavailable"
        className="rounded-md border border-surface-border bg-surface-raised px-4 py-3 text-xs text-slate-400"
      >
        AI yorumu bu analizde kullanılamadı (kapalı, atlandı ya da yanıt doğrulanamadı). Kural
        tabanlı özet, deterministik değerlendirmenin altında gösterilir.
      </p>
    );
  }
  return <AIAnalysisPanel analysis={analysis} />;
}

export function AnalystReport({ result }: { result: EnrichmentDTO }) {
  const deterministicNarrative =
    result.ai_analysis?.source === "deterministic" ? result.ai_analysis : null;

  return (
    <div className="space-y-4" data-testid="analyst-report">
      <SocSummary result={result} />

      <RiskSummaryCard risk={result.risk} meta={result.meta} />
      {deterministicNarrative ? <AIAnalysisPanel analysis={deterministicNarrative} /> : null}

      <ProviderResults
        providers={result.providers}
        audience="analyst"
        breakdown={result.risk.breakdown ?? null}
      />
      <MitreMatrix techniques={result.mitre} />
      <AnalystAiSection analysis={result.ai_analysis} />

      {result.report_id ? (
        <Card title="Kaydedilmiş Rapor">
          <p className="text-sm text-slate-400">
            Bu enrichment işlemi için bir rapor kaydedildi.
          </p>
          <Link
            to={`/reports/${result.report_id}`}
            className="mt-2 inline-block break-all font-mono text-sm text-accent hover:underline"
          >
            Raporu görüntüle {toDisplayString(result.report_id)}
          </Link>
        </Card>
      ) : null}
    </div>
  );
}
