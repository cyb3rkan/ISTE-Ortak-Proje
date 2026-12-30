/** Analysis page: usage of the providers that answer for the typed IOC type. */
import type { ProviderUsage } from "@/auth/usageApi";
import { IOC_GROUPS } from "@/lib/iocKind";
import type { IocGroup } from "@/lib/iocKind";
import { providersFor } from "@/lib/providerCatalog";
import { usageLevel, usageLevelLabel, usageShort } from "@/lib/usage";

import { LEVEL_TEXT } from "./UsageBar";

interface UsageStripProps {
  usage: readonly ProviderUsage[] | null;
  group: IocGroup;
  /** Providers the analysis will use; null when not known. */
  inUse: ReadonlySet<string> | null;
}

export function UsageStrip({ usage, group, inUse }: UsageStripProps) {
  const rows = providersFor(group).flatMap((p) => {
    const u = usage?.find((x) => x.provider === p.id);
    return u?.key_configured && (inUse === null || inUse.has(p.id)) ? [u] : [];
  });
  if (rows.length === 0) return null;
  const label = IOC_GROUPS.find((g) => g.group === group)?.label ?? group;
  return (
    <div data-testid="usage-strip" className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-xs text-slate-400">
      <span id="usage-strip-label">{label} için kullanım:</span>
      <ul aria-labelledby="usage-strip-label" className="flex flex-wrap gap-x-4 gap-y-1">
        {rows.map((u) => {
          const level = usageLevel(u);
          return (
            <li key={u.provider} data-level={level}>
              <span lang="en">{u.name}</span>{" "}
              <b className={`font-semibold tabular-nums ${LEVEL_TEXT[level]}`}>{usageShort(u)}</b>
              {level === "warn" || level === "full" ? (
                <span className={LEVEL_TEXT[level]}> · {usageLevelLabel(u).toLocaleLowerCase("tr-TR")}</span>
              ) : null}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
