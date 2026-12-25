import { useState } from "react";

import { Card } from "@/components/common/Card";
import { formatPercent, formatDuration } from "@/lib/format";
import { prettyJson, toDisplayString } from "@/lib/safeRender";
import type { AIAnalysisDTO, AIAnalysisSource } from "@/types/api";

// Anlatının kaynağı. Skor, seviye ve kanıtlar her iki durumda da
// deterministik katmandan gelir; kaynak yalnızca metni etiketler.
const SOURCE_BADGE: Record<
  AIAnalysisSource,
  { label: string; className: string; title: string }
> = {
  ai: {
    label: "AI anlatısı",
    className: "border-accent/40 bg-accent/10 text-accent",
    title:
      "Doğrulanmış model yanıtı. Skor, seviye ve kanıtlar deterministik katmandan gelir; AI bunları değiştirmez.",
  },
  deterministic: {
    label: "Deterministik özet — AI kullanılmadı",
    className: "border-slate-600/50 bg-slate-700/20 text-slate-300",
    title:
      "Kurallardan üretilen özet: AI kapalı, atlandı ya da yanıtı kullanılamadı.",
  },
};

function StringList({ title, items }: { title: string; items: string[] }) {
  if (!items || items.length === 0) return null;
  return (
    <div>
      <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-400">
        {title}
      </p>
      <ul className="space-y-1">
        {items.map((item, i) => (
          <li key={i} className="flex gap-2 text-sm text-slate-300">
            <span className="text-accent" aria-hidden>
              ▸
            </span>
            <span className="wrap-break-word">{toDisplayString(item)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const PRIORITY_CLASSES: Record<string, string> = {
  critical: "bg-risk-critical/15 text-risk-critical border-risk-critical/40",
  high: "bg-risk-high/15 text-risk-high border-risk-high/40",
  medium: "bg-risk-medium/15 text-risk-medium border-risk-medium/40",
  low: "bg-risk-low/15 text-risk-low border-risk-low/40",
};

function PrioritizedRecs({
  recs,
}: {
  recs: Array<Record<string, string>>;
}) {
  if (recs.length === 0) return null;
  return (
    <div>
      <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-400">
        Önceliklendirilmiş öneriler
      </p>
      <ul className="space-y-2">
        {recs.map((rec, i) => {
          const priority = (rec.priority ?? "medium").toLowerCase();
          const cls = PRIORITY_CLASSES[priority] ?? PRIORITY_CLASSES.medium;
          return (
            <li
              key={i}
              className="rounded-md border border-surface-border bg-surface p-2.5"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span lang="en"
                  className={`rounded-sm border px-1.5 py-0.5 text-xs font-semibold uppercase ${cls}`}
                >
                  {priority}
                </span>
                <span className="text-sm text-slate-200">
                  {toDisplayString(rec.action)}
                </span>
              </div>
              {rec.rationale ? (
                <p className="mt-1 text-xs text-slate-400">
                  {toDisplayString(rec.rationale)}
                </p>
              ) : null}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function AuditTrail({ trail }: { trail: Record<string, unknown> }) {
  const [open, setOpen] = useState(false);
  const model = toDisplayString(trail.model);
  const promptTokens = trail.prompt_tokens;
  const completionTokens = trail.completion_tokens;
  const latency =
    typeof trail.latency_s === "number" ? trail.latency_s * 1000 : null;

  return (
    <div className="mt-4 rounded-md border border-surface-border bg-surface">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        data-testid="audit-trail-toggle"
        className="flex w-full items-center justify-between px-3 py-2 text-left text-xs font-medium text-slate-400"
        aria-expanded={open}
      >
        <span>AI çağrı metadata'sı</span>
        <span aria-hidden>{open ? "▾" : "▸"}</span>
      </button>
      {open ? (
        <div className="border-t border-surface-border px-3 py-2 text-xs text-slate-400">
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1">
            {model ? (
              <>
                <dt className="text-slate-500">Model</dt>
                <dd className="font-mono text-slate-300">{model}</dd>
              </>
            ) : null}
            {promptTokens != null ? (
              <>
                <dt className="text-slate-500">Prompt token'ları</dt>
                <dd className="font-mono text-slate-300">
                  {toDisplayString(promptTokens)}
                </dd>
              </>
            ) : null}
            {completionTokens != null ? (
              <>
                <dt className="text-slate-500">Completion token'ları</dt>
                <dd className="font-mono text-slate-300">
                  {toDisplayString(completionTokens)}
                </dd>
              </>
            ) : null}
            {latency != null ? (
              <>
                <dt className="text-slate-500">Gecikme</dt>
                <dd className="font-mono text-slate-300">
                  {formatDuration(latency)}
                </dd>
              </>
            ) : null}
          </dl>
          {/* Ham metadata düz metin olarak gösterilir — asla HTML değil. */}
          <pre className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap wrap-break-word rounded-sm bg-surface-raised p-2 font-mono text-[11px] text-slate-500">
            {prettyJson(trail)}
          </pre>
        </div>
      ) : null}
    </div>
  );
}

interface AIAnalysisPanelProps {
  analysis: AIAnalysisDTO;
  /**
   * `analyst` (varsayılan): tam panel. `everyday`: aynı AI analizi (özet,
   * bulgular, gerekçeler) — SOC'a özel öneri listeleri (düz ve
   * önceliklendirilmiş; ör. "host'u izole et"), `analyst_note` ve AI çağrı
   * metadata'sı (model, token, ham iz) gösterilmez. Gündelik kullanıcının ne
   * yapacağını rapordaki "Ne yapmalıyım?" bölümü söyler.
   */
  audience?: "analyst" | "everyday";
}

export function AIAnalysisPanel({ analysis, audience = "analyst" }: AIAnalysisPanelProps) {
  const forAnalyst = audience === "analyst";
  // `recommendations` is the legacy flat mirror of the prioritized list; show
  // only items not already rendered with a priority badge.
  const prioritizedActions = new Set(
    analysis.prioritized_recommendations.map((r) => r.action),
  );
  const flatRecommendations = (analysis.recommendations ?? []).filter(
    (r) => !prioritizedActions.has(r),
  );
  const source = analysis.source ?? null;
  const badge = source ? SOURCE_BADGE[source] : null;
  const deterministic = source === "deterministic";

  return (
    <Card
      title={
        deterministic ? "Deterministik Analiz" : source === "ai" ? "AI Analizi" : "Analiz anlatısı"
      }
    >
      {!badge ? (
        // Eski backend `source` göndermez: metin AI çıktısı gibi etiketlenmez.
        <p data-testid="ai-source-unknown" className="mb-3 text-xs text-slate-400">
          Bu anlatının AI tarafından mı yoksa kurallardan mı üretildiği bildirilmedi. Skor, seviye
          ve kanıtlar deterministik katmandan gelir.
        </p>
      ) : null}
      {source && badge ? (
        <p
          data-testid="ai-source-badge"
          data-source={source}
          title={badge.title}
          className={`mb-3 inline-flex items-center rounded-sm border px-2 py-0.5 text-xs font-medium ${badge.className}`}
        >
          {badge.label}
        </p>
      ) : null}

      {deterministic && analysis.audit_trail ? (
        <p
          data-testid="ai-fallback-note"
          className="mb-3 text-xs text-slate-400"
        >
          Bir AI çağrısı yapıldı ancak yanıtı kullanılmadı (hata ya da
          doğrulanamayan çıktı); aşağıdaki özet kurallardan üretildi.
        </p>
      ) : null}

      {analysis.requires_human_review ? (
        <div
          role="alert"
          data-testid="human-review-banner"
          className="mb-4 flex items-start gap-2 rounded-md border border-risk-medium/50 bg-risk-medium/10 px-3 py-2.5"
        >
          <span className="text-risk-medium" aria-hidden>
            ⚠
          </span>
          <div>
            <p className="text-sm font-semibold text-risk-medium">
              İnsan incelemesi gerekli
            </p>
            <p className="text-xs text-slate-400">
              Kanıtlar belirsiz — işlem yapılmadan önce bir analist bu sonucu
              doğrulamalıdır.
            </p>
          </div>
        </div>
      ) : null}

      {analysis.summary ? (
        <p className="text-sm text-slate-200">
          {toDisplayString(analysis.summary)}
        </p>
      ) : null}

      {forAnalyst && analysis.analyst_note ? (
        <p className="mt-2 wrap-break-word text-sm italic text-slate-400">
          {toDisplayString(analysis.analyst_note)}
        </p>
      ) : null}

      <div className="mt-3 flex flex-wrap gap-4 text-xs text-slate-500">
        {/* Deterministik özette AI güveni yoktur (0); gösterilmez. */}
        {!deterministic ? (
          <span>AI confidence: {formatPercent(analysis.ai_confidence)}</span>
        ) : null}
        <span>
          Detection confidence: {formatPercent(analysis.detection_confidence)}
        </span>
        {!deterministic && analysis.confidence ? (
          <span>Confidence: {formatPercent(analysis.confidence)}</span>
        ) : null}
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
        <StringList title="Temel bulgular" items={analysis.key_findings} />
        {forAnalyst ? <StringList title="Öneriler" items={flatRecommendations} /> : null}
        <StringList title="Neden zararlı" items={analysis.why_malicious} />
        <StringList title="Neden güvenli" items={analysis.why_benign} />
      </div>

      {forAnalyst && analysis.prioritized_recommendations.length > 0 ? (
        <div className="mt-4">
          <PrioritizedRecs recs={analysis.prioritized_recommendations} />
        </div>
      ) : null}

      {analysis.weak_signals.length > 0 ? (
        <div className="mt-4 rounded-md border border-risk-medium/30 bg-risk-medium/5 p-3">
          <p className="mb-1 text-xs font-medium uppercase tracking-wide text-risk-medium">
            Zayıf sinyaller
          </p>
          <ul className="space-y-1">
            {analysis.weak_signals.map((signal, i) => (
              <li key={i} className="text-sm text-slate-400">
                {toDisplayString(signal.message ?? signal)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {analysis.tags.length > 0 ? (
        <div className="mt-4 flex flex-wrap gap-1.5">
          {analysis.tags.map((tag, i) => (
            <span
              key={i}
              className="rounded-full bg-accent/10 px-2 py-0.5 text-xs text-accent"
            >
              {toDisplayString(tag)}
            </span>
          ))}
        </div>
      ) : null}

      {forAnalyst && analysis.audit_trail ? (
        <AuditTrail trail={analysis.audit_trail} />
      ) : null}
    </Card>
  );
}