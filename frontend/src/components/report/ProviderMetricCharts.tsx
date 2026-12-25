/**
 * Sağlayıcıya özgü, gerçek ve anlamlı metriklerin görselleri.
 *
 * Yalnızca iki sağlayıcının yanıtında ölçeği belli bir metrik vardır:
 *  - VirusTotal: motor kararları (`*_count` / `total_engines`) — bir bütünün
 *    parçaları → ince segmentli çubuk + metin listesi.
 *  - AbuseIPDB: `abuse_confidence_score` (0–100, AbuseIPDB'nin kendi ölçeği)
 *    → ölçer (meter).
 * Diğer sağlayıcıların sayıları (OTX pulse, Shodan port, …) üst sınırı olmayan
 * sayımlar veya kategorilerdir; onlar için grafik çizilmez. Eksik/`null`
 * değerler sıfır kabul edilmez ve hiçbir görsel deterministik skoru yeniden
 * hesaplamaz.
 */

import { num, vtCounts } from "./reportLanguage";

interface MetricChartProps {
  summary: Record<string, unknown>;
}

// Renk + metin etiketi birlikte kullanılır (renk tek başına anlam taşımaz).
// Palet koyu yüzeyde (#111a2e) dataviz doğrulayıcısıyla kontrol edildi:
// CVD ayrımı, normal görüş ayrımı ve 3:1 kontrast geçer.
const VT_SEGMENTS = [
  { key: "malicious", label: "Malicious", color: "#ef4444" },
  { key: "suspicious", label: "Suspicious", color: "#eab308" },
  { key: "harmless", label: "Harmless", color: "#94a3b8" },
  { key: "undetected", label: "Undetected", color: "#64748b" },
] as const;

function share(part: number, whole: number): string {
  return `%${Math.round((part / whole) * 100)}`;
}

/** VirusTotal motor kararlarının dağılımı. Veri tutarsızsa veya yoksa hiçbir şey çizmez. */
export function VirusTotalEngineChart({ summary }: MetricChartProps) {
  const vt = vtCounts(summary);
  const total = vt.total;
  if (total == null || total <= 0 || vt.malicious == null) return null;

  const parts = VT_SEGMENTS.flatMap((seg) => {
    const value = vt[seg.key];
    return value == null ? [] : [{ ...seg, value }];
  });
  const reported = parts.reduce((sum, p) => sum + p.value, 0);
  if (reported > total) return null; // tutarsız veri: görselleştirme uydurma
  const remainder = total - reported;
  const noResult = num(summary.no_result_engines);

  const description = [
    ...parts.map((p) => `${p.label}: ${p.value}`),
    remainder > 0 ? `Ayrıntısı bildirilmeyen: ${remainder}` : null,
  ]
    .filter(Boolean)
    .join(", ");

  return (
    <figure data-testid="vt-engine-chart" className="space-y-2">
      <figcaption className="text-xs text-slate-400">
        <span className="font-medium text-slate-200">VirusTotal · Engine kararları</span>
        {" — "}birim: engine sayısı; karar veren {total} engine içinde.
      </figcaption>
      <div
        role="img"
        aria-label={`VirusTotal engine kararları, toplam ${total} engine. ${description}.`}
        className="flex h-2 w-full gap-[2px] overflow-hidden rounded-full bg-slate-700/40"
      >
        {parts
          .filter((p) => p.value > 0)
          .map((p) => (
            <div
              key={p.key}
              title={`${p.label}: ${p.value} engine (${share(p.value, total)})`}
              className="h-full rounded-full"
              style={{ width: `${(p.value / total) * 100}%`, backgroundColor: p.color }}
            />
          ))}
      </div>
      <ul className="grid grid-cols-1 gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
        {parts.map((p) => (
          <li key={p.key} className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-slate-300">
              <span
                aria-hidden
                className="inline-block h-2 w-2 shrink-0 rounded-full"
                style={{ backgroundColor: p.color }}
              />
              {p.label}
            </span>
            <span className="font-mono text-slate-200">
              {p.value} <span className="text-slate-500">({share(p.value, total)})</span>
            </span>
          </li>
        ))}
        {remainder > 0 ? (
          <li className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-slate-400">
              <span
                aria-hidden
                className="inline-block h-2 w-2 shrink-0 rounded-full border border-slate-500"
              />
              Ayrıntısı bildirilmeyen
            </span>
            <span className="font-mono text-slate-300">{remainder}</span>
          </li>
        ) : null}
      </ul>
      {noResult != null && noResult > 0 ? (
        <p className="text-xs text-slate-500">
          {noResult} motor sonuç vermedi; bunlar ne temiz ne zararlı sayılır ve toplama dahil
          değildir.
        </p>
      ) : null}
    </figure>
  );
}

/** AbuseIPDB's own 0–100 scale → colour family of its meter. */
function abuseTone(score: number): "red" | "orange" | "yellow" | "green" {
  if (score >= 75) return "red";
  if (score >= 40) return "orange";
  if (score >= 10) return "yellow";
  return "green";
}

/** AbuseIPDB'nin kendi 0–100 kötüye kullanım güven puanı. */
export function AbuseConfidenceMeter({ summary }: MetricChartProps) {
  const score = num(summary.abuse_confidence_score);
  if (score == null || score < 0 || score > 100) return null;

  return (
    <figure data-testid="abuse-confidence-meter" className="space-y-1.5">
      <figcaption className="flex items-baseline justify-between gap-2 text-xs">
        <span className="text-slate-400">
          <span className="font-medium text-slate-200">AbuseIPDB · Abuse confidence score</span>
          {" — "}0–100, AbuseIPDB'ye gelen abuse report'lara dayanan kendi ölçeği; bu raporun risk
          score'u değildir
        </span>
        <span className={`shrink-0 font-mono font-semibold text-grad-${abuseTone(score)}`}>{score}/100</span>
      </figcaption>
      <div
        role="meter"
        aria-label="AbuseIPDB abuse confidence score"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={score}
        aria-valuetext={`${score} / 100`}
        className="h-2 w-full overflow-hidden rounded-full bg-white/10"
      >
        <div className={`h-full rounded-full bar-grad-${abuseTone(score)}`} style={{ width: `${score}%` }} />
      </div>
    </figure>
  );
}

/** Sağlayıcının yanıtında görselleştirilebilir bir metrik var mı? */
export function ProviderMetricChart({
  providerKey,
  summary,
}: MetricChartProps & { providerKey: string | null }) {
  if (providerKey === "virustotal") return <VirusTotalEngineChart summary={summary} />;
  if (providerKey === "abuseipdb") return <AbuseConfidenceMeter summary={summary} />;
  return null;
}
