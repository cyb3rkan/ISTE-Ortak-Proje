/**
 * AI analyst side panel (design E): the narrative summary and the numbered
 * prioritised steps. Advisory only — the deterministic score is the verdict.
 * Shows only fields the server sent for this audience. Everyday users get the
 * summary only: the prioritised steps are SOC actions (isolate, block, hunt),
 * and their plain-language actions live in the report's "Ne yapmalıyım?".
 */
import { Icon } from "@/components/common/Icon";
import type { ReportAudience } from "@/components/report/reportAudience";
import type { AIAnalysisDTO } from "@/types/api";

const PRIORITY: Record<string, { label: string; className: string }> = {
  high: { label: "Yüksek", className: "text-orange-200 bg-orange-500/15" },
  medium: { label: "Orta", className: "text-yellow-100 bg-yellow-500/15" },
  low: { label: "Düşük", className: "text-green-200 bg-green-500/15" },
};

interface AiSidePanelProps {
  analysis: AIAnalysisDTO | null | undefined;
  onClose: () => void;
  audience?: ReportAudience;
}

export function AiSidePanel({ analysis, onClose, audience = "analyst" }: AiSidePanelProps) {
  const forAnalyst = audience === "analyst";
  const fromAi = analysis?.source === "ai";
  const title = fromAi ? "Yapay zekâ yorumu" : "Kural tabanlı özet";
  const summary = typeof analysis?.summary === "string" ? analysis.summary.trim() : "";
  const steps = (forAnalyst ? (analysis?.prioritized_recommendations ?? []) : []).filter(
    (step) => step && typeof step.action === "string" && step.action.trim(),
  );

  return (
    <aside className="glass flex flex-col gap-3 p-4" aria-label={title} data-testid="ai-side-panel">
      <div className="flex items-center justify-between">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <Icon name="sparkles" className="h-4 w-4 text-indigo-300" />
          {title}
        </h2>
        <button
          type="button"
          onClick={onClose}
          aria-label="Paneli kapat"
          className="rounded-md p-1 text-slate-400 hover:bg-white/5 hover:text-slate-200"
        >
          <Icon name="close" className="h-4 w-4" />
        </button>
      </div>
      <p className="text-xs text-slate-400">
        {fromAi ? "Yapay zekâ tarafından yazıldı" : "Kurallardan üretildi; metni yapay zekâ yazmadı."}
      </p>
      {summary ? <p className="text-sm leading-relaxed text-slate-200">{summary}</p> : null}
      {!analysis ? <p className="text-sm text-slate-400">Bu analiz için özet yok.</p> : null}

      {steps.length > 0 ? (
        <>
          <div className="divider-fade" aria-hidden="true" />
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Önerilen adımlar</h3>
          <ol className="space-y-2">
            {steps.map((step, index) => {
              const priority = PRIORITY[(step.priority ?? "").toLowerCase()];
              return (
                <li
                  key={`${index}-${step.action}`}
                  className="flex gap-2.5 rounded-xl bg-[linear-gradient(180deg,rgb(50_50_100/0.26),rgb(30_30_60/0.14))] px-3 py-2 text-sm text-slate-200"
                >
                  <span
                    aria-hidden="true"
                    className="mt-0.5 grid h-5 w-5 shrink-0 place-items-center rounded-full bg-[linear-gradient(135deg,#a5b4fc,#6366f1)] text-[11px] font-semibold text-white"
                  >
                    {index + 1}
                  </span>
                  <span className="min-w-0">
                    {step.action}
                    {priority ? (
                      <span className={`ml-2 rounded px-1.5 py-0.5 text-[10px] font-semibold ${priority.className}`}>
                        {priority.label}
                      </span>
                    ) : null}
                  </span>
                </li>
              );
            })}
          </ol>
        </>
      ) : null}

      {!forAnalyst && analysis ? (
        <p data-testid="ai-side-panel-actions-hint" className="text-xs text-slate-400">
          Ne yapman gerektiği, raporun başındaki <b className="font-medium text-slate-200">Ne yapmalıyım?</b> bölümünde.
        </p>
      ) : null}

      <p className="mt-auto text-[11px] text-slate-500">{fromAi ? "Yapay zekâ yorumu tavsiyedir; karar" : "Karar"} deterministik skora dayanır.</p>
    </aside>
  );
}
