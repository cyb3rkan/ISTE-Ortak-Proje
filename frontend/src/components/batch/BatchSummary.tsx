import { Card } from "@/components/common/Card";
import { normalizeRiskLevel } from "@/lib/format";
import type { BatchSummary as BatchSummaryType, EnrichmentDTO } from "@/types/api";

function num(value: unknown): number {
  return typeof value === "number" ? value : 0;
}

function Stat({
  label,
  value,
  tone = "default",
}: {
  label: string;
  value: number;
  tone?: "default" | "ok" | "warn" | "error";
}) {
  const toneClass =
    tone === "ok"
      ? "text-grad-green"
      : tone === "warn"
        ? "text-grad-yellow"
        : tone === "error"
          ? "text-grad-red"
          : "text-grad-indigo";
  return (
    <div className="glass p-3 text-center">
      <p className={`font-mono text-2xl font-bold ${toneClass}`}>{value}</p>
      <p className="mt-0.5 text-xs uppercase tracking-wide text-slate-500">
        {label}
      </p>
    </div>
  );
}

const SEGMENTS = [
  { level: "CRITICAL", label: "Kritik", fill: "bg-[linear-gradient(90deg,#f87171,#fb7185)]", dot: "bg-risk-critical" },
  { level: "HIGH", label: "Yüksek", fill: "bg-[linear-gradient(90deg,#fb923c,#fbbf24)]", dot: "bg-risk-high" },
  { level: "MEDIUM", label: "Orta", fill: "bg-[linear-gradient(90deg,#facc15,#fde68a)]", dot: "bg-risk-medium" },
  { level: "LOW", label: "Düşük", fill: "bg-[linear-gradient(90deg,#4ade80,#2dd4bf)]", dot: "bg-risk-low" },
  { level: "UNKNOWN", label: "Belirsiz", fill: "bg-slate-400", dot: "bg-slate-400" },
  { level: "FAILED", label: "Başarısız", fill: "bg-slate-600", dot: "bg-slate-600" },
] as const;

/** One stacked bar: how many results landed on each level, plus failures. */
function RiskDistribution({ results, failed }: { results: readonly EnrichmentDTO[]; failed: number }) {
  const counts = new Map<string, number>();
  for (const r of results) {
    const level = normalizeRiskLevel(r.risk.level);
    const key = SEGMENTS.some((s) => s.level === level) ? level : "UNKNOWN";
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  if (failed > 0) counts.set("FAILED", failed);
  const parts = SEGMENTS.filter((s) => (counts.get(s.level) ?? 0) > 0).map((s) => ({ ...s, n: counts.get(s.level)! }));
  const total = parts.reduce((sum, p) => sum + p.n, 0);
  if (total === 0) return null;
  return (
    <div className="mt-4">
      <div
        role="img"
        aria-label={`Risk dağılımı: ${parts.map((p) => `${p.label} ${p.n}`).join(", ")}`}
        className="flex h-3 overflow-hidden rounded-full bg-white/10"
      >
        {parts.map((p) => (
          <span key={p.level} className={`block h-full ${p.fill}`} style={{ width: `${(p.n / total) * 100}%` }} />
        ))}
      </div>
      <div data-testid="risk-distribution-legend" aria-hidden="true" className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-300">
        {parts.map((p) => (
          <span key={p.level} className="inline-flex items-center gap-1.5">
            <span className={`h-2.5 w-2.5 rounded-[3px] ${p.dot}`} />
            {p.label} {p.n}
          </span>
        ))}
      </div>
    </div>
  );
}

export function BatchSummary({
  summary,
  results,
}: {
  summary: Partial<BatchSummaryType> & Record<string, unknown>;
  /** When given, a risk distribution bar is shown under the numbers. */
  results?: readonly EnrichmentDTO[];
}) {
  return (
    <Card title="Toplu Özet">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        <Stat label="Toplam" value={num(summary.total)} />
        <Stat label="Başarılı" value={num(summary.success)} tone="ok" />
        <Stat label="Başarısız" value={num(summary.failed)} tone="error" />
        <Stat
          label="Tekrar"
          value={num(summary.duplicates_removed)}
          tone="warn"
        />
        <Stat label="Benzersiz" value={num(summary.unique)} />
      </div>
      {results ? <RiskDistribution results={results} failed={num(summary.failed)} /> : null}
    </Card>
  );
}
