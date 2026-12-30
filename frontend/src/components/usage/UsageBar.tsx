import type { ProviderUsage } from "@/auth/usageApi";
import { usageLevel, usageLevelLabel, usageNumbers, usedShare } from "@/lib/usage";
import type { UsageLevel } from "@/lib/usage";

const BAR: Readonly<Record<UsageLevel, string>> = {
  normal: "bg-violet-500",
  warn: "bg-yellow-400",
  full: "bg-red-500",
  unknown: "bg-slate-500",
};
export const LEVEL_TEXT: Readonly<Record<UsageLevel, string>> = {
  normal: "text-violet-200",
  warn: "text-yellow-200",
  full: "text-red-200",
  unknown: "text-slate-300",
};

/** Bar of a known limit; nothing is drawn when the limit is unknown. */
export function UsageBar({ usage }: { usage: ProviderUsage }) {
  const share = usedShare(usage);
  if (share === null) return null;
  const level = usageLevel(usage);
  return (
    <div
      role="img"
      aria-label={`${usage.name}: ${usageNumbers(usage)} — ${usageLevelLabel(usage)}`}
      data-testid={`usage-bar-${usage.provider}`}
      data-level={level}
      className="h-2 overflow-hidden rounded-full bg-white/10"
    >
      <div className={`h-full rounded-full ${BAR[level]}`} style={{ width: `${share * 100}%` }} />
    </div>
  );
}
