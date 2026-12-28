import type { RiskDTO, ScoreAdjustmentDTO } from "@/types/api";

/**
 * Provider bazlı skor katkısı.
 *
 * İki farklı render modu bulunur:
 *  1. Numeric mode — backend `RiskDTO` içinde bir `breakdown` map'i
 *     ({ provider: points }) döndürüyorsa, her provider'ın katkısını
 *     puan bazlı bar olarak gösteririz.
 *  2. Fallback mode — `breakdown` yoksa graceful fallback uygulanır:
 *     `active_data_points` içindeki değerler (örn. "virustotal.malicious")
 *     provider prefix'ine göre gruplanır. Böylece analyst, ağırlıklar
 *     bilinmese bile hangi provider'ların skoru etkilediğini görebilir.
 */

const PROVIDER_LABELS: Record<string, string> = {
  virustotal: "VirusTotal",
  abuseipdb: "AbuseIPDB",
  shodan: "Shodan",
  otx: "AlienVault OTX",
  crowdsec: "CrowdSec",
  greynoise: "GreyNoise", // saved reports from before CrowdSec
  zerobounce: "ZeroBounce",
};

function signed(points: number): string {
  const rounded = Math.round(points);
  return `${rounded > 0 ? "+" : ""}${rounded} puan`;
}

function NumericBreakdown({
  breakdown,
  adjustments,
  score,
}: {
  breakdown: Record<string, number>;
  adjustments: ScoreAdjustmentDTO[];
  score: number;
}) {
  const entries = Object.entries(breakdown).filter(
    ([, points]) => Number.isFinite(points),
  );

  const max = Math.max(...entries.map(([, p]) => p), 1);
  const total = entries.reduce((sum, [, p]) => sum + p, 0);
  const adjustmentTotal = adjustments.reduce((sum, a) => sum + a.points, 0);
  // Legacy results (or a future backend rule) may not itemise every point.
  // Surface the gap explicitly instead of letting the numbers silently disagree.
  const unexplained = Math.round(score - total - adjustmentTotal);

  entries.sort((a, b) => b[1] - a[1]);

  return (
    <div className="space-y-2">
      <p className="text-xs text-slate-500">
        Sayısal provider katkıları (toplam {total.toFixed(0)} puan):
      </p>

      <ul className="space-y-1.5">
        {entries.map(([provider, points]) => {
          const pct = max > 0 ? Math.round((points / max) * 100) : 0;

          return (
            <li key={provider} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span lang="en" className="font-mono uppercase text-accent">
                  {PROVIDER_LABELS[provider] ?? provider}
                </span>

                <span className="font-mono text-slate-300">
                  {points.toFixed(0)} puan
                </span>
              </div>

              <div
                className="h-2 w-full overflow-hidden rounded-sm bg-slate-700/40"
                role="progressbar"
                aria-valuenow={points}
                aria-valuemin={0}
                aria-valuemax={max}
                aria-label={`${PROVIDER_LABELS[provider] ?? provider} skor katkısı`}
              >
                <div
                  className="h-full rounded-sm bar-grad-indigo"
                  style={{ width: `${pct}%` }}
                />
              </div>
            </li>
          );
        })}
      </ul>

      {adjustments.length > 0 ? (
        <div data-testid="score-adjustments">
          <p className="mb-1 text-xs text-slate-500">
            Provider dışı deterministic kurallar:
          </p>
          <ul className="space-y-1">
            {adjustments.map((adj, i) => (
              <li
                key={`${adj.key}-${i}`}
                className="flex items-center justify-between gap-2 text-xs"
              >
                <span className="text-slate-300">{adj.label}</span>
                <span className="shrink-0 font-mono text-slate-300">
                  {signed(adj.points)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {unexplained !== 0 ? (
        <p
          data-testid="breakdown-unexplained"
          className="text-xs text-risk-medium"
        >
          Kalem bazında açıklanmayan fark: {signed(unexplained)} (eski sonuç
          olabilir; analizi önbelleksiz yeniden çalıştırın).
        </p>
      ) : null}

      <p
        data-testid="breakdown-total"
        className="flex items-center justify-between border-t border-surface-border pt-1.5 text-xs font-medium text-slate-200"
      >
        <span>Toplam (final skor)</span>
        <span className="font-mono">{Math.round(score)} puan</span>
      </p>
    </div>
  );
}

function SignalFallback({ points }: { points: string[] }) {
  // "provider.field" formatındaki verileri provider prefix'ine göre grupla.
  const byProvider = new Map<string, string[]>();

  for (const point of points) {
    const dotIndex = point.indexOf(".");

    const provider = dotIndex > 0 ? point.slice(0, dotIndex) : "other";

    const field = dotIndex > 0 ? point.slice(dotIndex + 1) : point;

    const existing = byProvider.get(provider) ?? [];

    existing.push(field);

    byProvider.set(provider, existing);
  }

  return (
    <div className="space-y-2">
      <p className="text-xs text-slate-500">
        Skora katkı sağlayan sinyaller, provider bazında gruplandırılmıştır:
      </p>

      <ul className="space-y-1.5">
        {[...byProvider.entries()].map(([provider, fields]) => (
          <li
            key={provider}
            className="rounded-md border border-surface-border bg-surface p-2"
          >
            <span lang="en" className="font-mono text-xs uppercase text-accent">
              {provider}
            </span>

            <div className="mt-1 flex flex-wrap gap-1">
              {fields.map((field, i) => (
                <span
                  key={i}
                  className="rounded-sm bg-slate-700/40 px-1.5 py-0.5 font-mono text-xs text-slate-300"
                >
                  {field}
                </span>
              ))}
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ScoreBreakdown({ risk }: { risk: RiskDTO }) {
  const breakdown = risk.breakdown ?? null;

  const numericEntries = breakdown
    ? Object.entries(breakdown).filter(
        ([, p]) => Number.isFinite(p) && p > 0,
      )
    : [];

  const adjustments = (risk.score_adjustments ?? []).filter(
    (a) => a && Number.isFinite(a.points) && a.points !== 0,
  );

  // Backend kullanılabilir bir breakdown döndürdüyse Numeric mode önceliklidir.
  if (numericEntries.length > 0 || adjustments.length > 0) {
    return (
      <NumericBreakdown
        breakdown={Object.fromEntries(numericEntries)}
        adjustments={adjustments}
        score={risk.score}
      />
    );
  }

  const points = risk.active_data_points ?? [];

  if (points.length === 0) {
    return (
      <p
        data-testid="breakdown-unavailable"
        className="text-sm text-slate-500"
      >
        Bu sonuç için detaylı provider breakdown bilgisi mevcut değil.
      </p>
    );
  }

  return <SignalFallback points={points} />;
}