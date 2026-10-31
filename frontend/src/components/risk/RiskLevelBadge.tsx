import { normalizeRiskLevel, riskLevelClasses } from "@/lib/format";

interface RiskLevelBadgeProps {
  level: string;
  /** sm tablo hücreleri için, md kartlar için. */
  size?: "sm" | "md";
  /** Görünen metin; verilmezse normalize edilmiş seviye kodu (LOW, HIGH…) gösterilir. */
  label?: string;
}

export function RiskLevelBadge({
  level,
  size = "md",
  label,
}: RiskLevelBadgeProps) {
  const normalized = normalizeRiskLevel(level);
  const sizeClasses =
    size === "sm" ? "px-2 py-0.5 text-xs" : "px-3 py-1 text-sm";

  return (
    <span
      className={`inline-block rounded-md border font-semibold ${sizeClasses} ${riskLevelClasses(
        normalized,
      )}`}
    >
      {label ?? normalized}
    </span>
  );
}