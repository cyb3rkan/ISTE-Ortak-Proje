/**
 * Analist / SOC raporu — mevcut API'den gelen tüm teknik içerik.
 *
 * Sıra: A triaj özeti → B kaynak mutabakatı → C tespit → D altyapı → E tehdit
 * bağlamı → F zaman çizelgesi → G pivot → MITRE ATT&CK → deterministik risk
 * değerlendirmesi (+ kural tabanlı özet) → sağlayıcı alanları → AI yorumu →
 * tehdit avı / STIX. AI katmanı skoru değiştirmez ve `ai_analysis.source`
 * alanına göre etiketlenir. C–F yalnızca veri geldiyse görünür.
 */

import { Link } from "react-router";
import { AnalystTools } from "@/components/report/AnalystTools";

import { Card } from "@/components/common/Card";
import { AIAnalysisPanel } from "@/components/enrich/AIAnalysisPanel";
import { ProviderResults } from "@/components/enrich/ProviderResults";
import { RiskSummaryCard } from "@/components/enrich/RiskSummaryCard";
import { MitreMatrix } from "@/components/mitre/MitreMatrix";
import { PivotCard } from "@/components/soc/PivotCard";
import { DetectionCard, InfrastructureCard, ObservationTimeline, ThreatContextCard } from "@/components/soc/SocEvidence";
import { SourceConsensus, TriageSummary } from "@/components/soc/SocOverview";
import { toDisplayString } from "@/lib/safeRender";
import type { AIAnalysisDTO, EnrichmentDTO } from "@/types/api";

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

interface AnalystReportProps {
  result: EnrichmentDTO;
  /** False inside the result workspace, whose verdict hero already shows and copies the indicator. */
  showIndicator?: boolean;
}

export function AnalystReport({ result, showIndicator = true }: AnalystReportProps) {
  const deterministicNarrative =
    result.ai_analysis?.source === "deterministic" ? result.ai_analysis : null;

  return (
    <div className="space-y-4" data-testid="analyst-report">
      {/* Section ids: the saved-report table of contents links to them. */}
      <div id="rapor-ozet" className="scroll-mt-4 space-y-4">
        <TriageSummary result={result} showIndicator={showIndicator} />
        <SourceConsensus result={result} />
      </div>

      <div id="rapor-soc" className="scroll-mt-4 space-y-4">
        <DetectionCard result={result} />
        <InfrastructureCard result={result} />
        <ThreatContextCard result={result} />
        <ObservationTimeline result={result} />
        <PivotCard result={result} />
      </div>

      <div id="rapor-mitre" className="scroll-mt-4">
        <MitreMatrix techniques={result.mitre} />
      </div>

      <div id="rapor-risk" className="scroll-mt-4 space-y-4">
        <RiskSummaryCard risk={result.risk} meta={result.meta} completion={result.completion} />
        {deterministicNarrative ? <AIAnalysisPanel analysis={deterministicNarrative} /> : null}
      </div>

      <div id="rapor-provider" className="scroll-mt-4">
        <ProviderResults
          completion={result.completion}
          providers={result.providers}
          audience="analyst"
          breakdown={result.risk.breakdown ?? null}
        />
      </div>
      <div id="rapor-ai" className="scroll-mt-4">
        <AnalystAiSection analysis={result.ai_analysis} />
      </div>
      <AnalystTools result={result} />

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
