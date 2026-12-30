/**
 * SOC report A (triage summary) and B (source consensus).
 *
 * The score, level and confidence are the deterministic backend values. The
 * per-provider verdicts are read from each provider's own signal so the
 * analyst sees who says what; they never change the score.
 */
import { useState } from "react";
import type { ReactNode } from "react";

import { Panel } from "@/components/analyze/Panel";
import { formatAgo } from "@/components/cache/refreshWindow";
import { CopyButton } from "@/components/common/CopyButton";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { formatDuration } from "@/lib/format";
import { revealInvisible, toDisplayString } from "@/lib/safeRender";
import { consensus, contextBadges, sightings, sourceRows, VERDICT_LABEL } from "@/lib/socSignals";
import type { SourceRow } from "@/lib/socSignals";
import type { AIAnalysisDTO, EnrichmentDTO } from "@/types/api";

import { BADGE_CLASS, formatWhen, VERDICT_CLASS } from "./socUi";
import { verdictLevel } from "@/lib/verdict";

const EVIDENCE_STATUS_LABEL: Readonly<Record<string, string>> = {
  complete: "tam",
  partial: "kısmi",
  insufficient_data: "yetersiz veri",
};

function aiState(analysis: AIAnalysisDTO | null | undefined): string {
  if (!analysis) return "yok";
  if (analysis.source === "ai") return "eklendi";
  if (analysis.source === "deterministic") return "eklenmedi (kural tabanlı özet)";
  return "kaynak bildirilmedi";
}

function coverageText(result: EnrichmentDTO): string {
  const { evidence_status: status, provider_coverage: cov } = result.risk;
  if (!status) return "bildirilmedi";
  const counts =
    cov && Number.isFinite(cov.responded) && Number.isFinite(cov.queried) ? ` (${cov.responded}/${cov.queried})` : "";
  return `${EVIDENCE_STATUS_LABEL[status] ?? status}${counts}`;
}

interface KpiProps {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  lang?: string;
}

function Kpi({ label, value, sub, lang }: KpiProps) {
  return (
    <div className="min-w-0 rounded-xl bg-white/[0.03] px-3 py-2.5 ring-1 ring-indigo-300/10">
      <p lang={lang} className="truncate text-[11px] text-slate-400">{label}</p>
      <p className="mt-0.5 truncate text-lg font-semibold text-slate-50">{value}</p>
      {sub ? <p className="mt-0.5 truncate text-[11px] text-slate-500">{sub}</p> : null}
    </div>
  );
}

interface TriageSummaryProps {
  result: EnrichmentDTO;
  /** False when the page already shows and copies the indicator (result workspace hero). */
  showIndicator?: boolean;
}

export function TriageSummary({ result, showIndicator = true }: TriageSummaryProps) {
  const [now] = useState(() => Date.now());
  const { risk, meta } = result;
  const agreed = consensus(sourceRows(result));
  const seen = sightings(result);
  const badges = contextBadges(result);
  const requestId = typeof meta?.request_id === "string" ? meta.request_id : null;
  const fromCache = meta?.from_cache === true;
  const elapsed = typeof meta?.execution_time_ms === "number" && meta.execution_time_ms > 0 ? meta.execution_time_ms : null;
  const confidence =
    risk.detection_confidence != null && Number.isFinite(risk.detection_confidence)
      ? `%${Math.round(risk.detection_confidence * 100)}`
      : "—";
  const missing = (risk.unavailable_providers ?? []).filter((p) => typeof p === "string");

  return (
    <Panel title="Triaj özeti" icon="dashboard" note="ilk bakışta karar için">
      {showIndicator ? (
        <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p lang="en" className="text-[11px] uppercase tracking-wider text-slate-500">
              Indicator · {result.ioc_type}
            </p>
            <p className="mt-0.5 break-all font-mono text-lg text-slate-100">{revealInvisible(result.ioc)}</p>
          </div>
          <div className="flex items-center gap-2">
            {fromCache ? <span className="rounded-md bg-slate-700/40 px-2 py-0.5 text-xs text-slate-300">cache'den</span> : null}
            <CopyButton value={result.ioc} label="IOC Kopyala" />
          </div>
        </div>
      ) : null}

      <div data-testid="soc-summary" className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 xl:grid-cols-6">
        <Kpi
          label="Risk score"
          lang="en"
          value={<>{Math.round(risk.score)}<span className="text-xs font-normal text-slate-400">/100</span></>}
          sub={<RiskLevelBadge level={verdictLevel(risk, result.completion)} size="sm" />}
        />
        <Kpi
          label="Detection confidence"
          lang="en"
          value={confidence}
          sub={risk.evidence_strength ? `kanıt gücü: ${risk.evidence_strength}` : undefined}
        />
        <Kpi
          label="Kaynak mutabakatı"
          value={`${agreed.malicious} / ${agreed.answered}`}
          sub={`kötü niyetli diyor${agreed.suspicious ? ` · ${agreed.suspicious} şüpheli` : ""}`}
        />
        <Kpi
          label="Kapsam"
          value={coverageText(result)}
          sub={missing.length ? `yanıt yok: ${missing.join(", ")}` : undefined}
        />
        <Kpi
          label="İlk görülme"
          value={seen.first ? formatWhen(seen.first.at) : "—"}
          sub={seen.first ? seen.first.source : "kaynak bildirmedi"}
        />
        <Kpi
          label="Son aktivite"
          value={seen.last ? formatAgo(seen.last.at, now) : "—"}
          sub={seen.last ? `${seen.last.label} · ${seen.last.source}` : "kaynak bildirmedi"}
        />
      </div>

      {badges.length ? (
        <ul className="mt-3 flex flex-wrap gap-2" aria-label="Bağlam">
          {badges.map((b) => (
            <li key={b.label} className={`rounded-full border px-2.5 py-0.5 text-xs ${BADGE_CLASS[b.tone]}`}>
              {b.label}
            </li>
          ))}
        </ul>
      ) : null}

      <p className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
        <span>Yapay zekâ yorumu: {aiState(result.ai_analysis)}</span>
        {elapsed != null ? <span>Süre: {formatDuration(elapsed)}</span> : null}
        {requestId ? <span className="break-all font-mono">request_id: {toDisplayString(requestId)}</span> : null}
      </p>
    </Panel>
  );
}

function Row({ row }: { row: SourceRow }) {
  return (
    <tr data-testid="source-row" data-provider={row.name} data-verdict={row.verdict} className="border-b border-indigo-300/[0.06] last:border-0">
      <th scope="row" className="py-2 pr-3 text-left font-medium text-slate-100">{row.name}</th>
      <td className="py-2 pr-3">
        <span className={`whitespace-nowrap rounded-md px-2 py-0.5 text-[11px] font-semibold ring-1 ${VERDICT_CLASS[row.verdict]}`}>
          {VERDICT_LABEL[row.verdict]}
        </span>
      </td>
      <td className="py-2 pr-3 text-slate-300">{row.indicator ? toDisplayString(row.indicator) : "—"}</td>
      <td className="hidden whitespace-nowrap py-2 pr-3 text-slate-400 md:table-cell">{row.lastSeen != null ? formatWhen(row.lastSeen) : "—"}</td>
      <td className="whitespace-nowrap py-2 pr-3 text-right font-mono text-slate-300">
        {row.responseMs != null ? `${Math.round(row.responseMs)} ms` : "—"}
      </td>
      <td className="whitespace-nowrap py-2 text-right font-mono text-slate-100">
        {row.points == null ? "—" : row.points > 0 ? `+${row.points}` : String(row.points)}
      </td>
    </tr>
  );
}

export function SourceConsensus({ result }: { result: EnrichmentDTO }) {
  const rows = sourceRows(result);
  if (!rows.length) return null;
  return (
    <Panel title="Kaynak mutabakatı" icon="providers" note="her provider tek satırda — kim ne diyor?">
      <div className="-mx-1 overflow-x-auto px-1">
        <table className="w-full min-w-[560px] border-collapse text-[13px]">
          <thead>
            <tr className="border-b border-indigo-300/[0.12] text-left text-[11px] text-slate-400">
              <th scope="col" className="py-1.5 pr-3 font-semibold">Provider</th>
              <th scope="col" className="py-1.5 pr-3 font-semibold">Hüküm</th>
              <th scope="col" className="py-1.5 pr-3 font-semibold">Ana gösterge</th>
              <th scope="col" className="hidden py-1.5 pr-3 font-semibold md:table-cell">Son veri</th>
              <th scope="col" className="py-1.5 pr-3 text-right font-semibold">Yanıt</th>
              <th scope="col" className="py-1.5 text-right font-semibold">Skor katkısı</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <Row key={row.name} row={row} />
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-[11.5px] text-slate-500">
        Hüküm her provider'ın kendi sinyalinden okunur. Risk score bundan bağımsız, deterministik kurallarla hesaplanır.
      </p>
    </Panel>
  );
}
