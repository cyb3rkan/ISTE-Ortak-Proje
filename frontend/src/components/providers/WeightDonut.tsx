/**
 * Score coefficients as a donut (the user asked for a pie). Values are always
 * written in the legend too, so the chart is never colour-only; each slice
 * has a hover title; 2 px surface gaps separate the slices.
 */
import { findProvider } from "@/lib/providerCatalog";
import { PROVIDER_WEIGHTS, WEIGHT_SERIES } from "@/lib/providerWeights";

const SIZE = 180;
const R = SIZE / 2;
const INNER = R * 0.62;

function point(radius: number, angle: number): string {
  return `${(R + radius * Math.cos(angle)).toFixed(2)} ${(R + radius * Math.sin(angle)).toFixed(2)}`;
}

export function WeightDonut() {
  const series = WEIGHT_SERIES.map((s) => ({
    ...s,
    name: findProvider(s.id)?.name ?? s.id,
    weight: PROVIDER_WEIGHTS[s.id],
  }));
  const total = series.reduce((sum, s) => sum + s.weight, 0);
  let start = -Math.PI / 2;
  const slices = series.map((s) => {
    const end = start + (s.weight / total) * Math.PI * 2;
    const large = end - start > Math.PI ? 1 : 0;
    const d = `M ${point(R, start)} A ${R} ${R} 0 ${large} 1 ${point(R, end)} L ${point(INNER, end)} A ${INNER} ${INNER} 0 ${large} 0 ${point(INNER, start)} Z`;
    start = end;
    return { ...s, d };
  });

  return (
    <div className="flex flex-col items-center gap-5 sm:flex-row">
      <div className="relative shrink-0" style={{ width: SIZE, height: SIZE }}>
        <svg
          viewBox={`0 0 ${SIZE} ${SIZE}`}
          width={SIZE}
          height={SIZE}
          role="img"
          aria-label={`Skor katsayıları: ${series.map((s) => `${s.name} ${s.weight}`).join(", ")}`}
        >
          {slices.map((s) => (
            <path key={s.id} d={s.d} fill={s.color} stroke="#14142c" strokeWidth={2} className="transition hover:brightness-125">
              <title>{`${s.name}: katsayı ${s.weight} (%${Math.round((s.weight / total) * 100)})`}</title>
            </path>
          ))}
        </svg>
        <div className="pointer-events-none absolute inset-0 grid place-items-center text-center" aria-hidden="true">
          <div>
            <div className="text-2xl font-bold text-slate-50">{total}</div>
            <div className="text-[11px] text-slate-400">puan</div>
          </div>
        </div>
      </div>
      <div className="w-full min-w-0">
        <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-indigo-300">
          Genel skorda kaynak katsayıları
        </p>
        <ul data-testid="weight-legend" className="grid gap-1.5 text-[13px] text-slate-200">
          {series.map((s) => (
            <li key={s.id} className="flex items-center gap-2">
              <span aria-hidden="true" className="h-2.5 w-2.5 shrink-0 rounded-[3px]" style={{ background: s.color }} />
              <span lang="en">{s.name}</span>
              <b className="ml-auto font-mono font-semibold text-slate-100">{s.weight}</b>
              <span className="w-10 text-right text-xs text-slate-400">%{Math.round((s.weight / total) * 100)}</span>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-[11.5px] leading-relaxed text-slate-400">
          Katsayılar şu an elle belirlenmiş sabit üst puanlardır (toplam {total}). Regresyon analizinden
          yeni katsayılar geldiğinde tek bir yerden güncellenir; grafik kendiliğinden değişir.
        </p>
      </div>
    </div>
  );
}
