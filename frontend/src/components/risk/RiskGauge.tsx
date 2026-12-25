import { normalizeRiskLevel } from "@/lib/format";
import { riskTone, textGrad } from "@/lib/riskTone";

interface RiskGaugeProps {
  /** 0..100 risk skoru. */
  score: number;
  level: string;
}

const LEVEL_STROKE: Record<string, string> = {
  LOW: "#22c55e",
  MEDIUM: "#eab308",
  HIGH: "#f97316",
  CRITICAL: "#ef4444",
  UNKNOWN: "#64748b",
};

/**
 * 0-100 risk skoru için yarım daire SVG gauge bileşeni.
 *
 * Tamamen SVG + CSS kullanır — chart dependency içermez.
 * Arc uzunluğu, yarım daire path'i üzerinde stroke-dasharray yöntemiyle oluşturulur.
 */
export function RiskGauge({ score, level }: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const normalized = normalizeRiskLevel(level);
  const stroke = LEVEL_STROKE[normalized] ?? LEVEL_STROKE.UNKNOWN;

  // Yarım daire: radius 80, arc uzunluğu = π * r.
  const radius = 80;
  const arcLength = Math.PI * radius;
  const filled = (clamped / 100) * arcLength;

  return (
    <div className="relative inline-flex flex-col items-center">
      <svg
        width="200"
        height="110"
        viewBox="0 0 200 110"
        role="img"
        aria-label={`Risk skoru ${Math.round(clamped)} / 100`}
      >
        {/* Arka plan track */}
        <path
          d="M 20 100 A 80 80 0 0 1 180 100"
          fill="none"
          stroke="#1e293b"
          strokeWidth="14"
          strokeLinecap="round"
        />
        {/* Değer arc'ı */}
        <path
          d="M 20 100 A 80 80 0 0 1 180 100"
          fill="none"
          stroke={stroke}
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${arcLength}`}
        />
      </svg>
      <div className="-mt-10 flex flex-col items-center">
        <span className={`font-mono text-3xl font-bold ${textGrad(riskTone(level))}`}>
          {Math.round(clamped)}
        </span>
        <span className="text-xs text-slate-500">/ 100</span>
      </div>
    </div>
  );
}