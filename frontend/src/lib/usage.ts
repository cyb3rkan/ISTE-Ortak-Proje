/** Provider usage in words and numbers. Unknown values stay unknown, never 0. */
import type { ProviderUsage } from "@/auth/usageApi";
import { detectIocKind, groupOf } from "@/lib/iocKind";
import { PROVIDERS } from "@/lib/providerCatalog";
import type { ProviderId } from "@/lib/providerCatalog";
import { resetText } from "@/lib/resetTime";
import type { IocType } from "@/types/api";

export type UsageLevel = "normal" | "warn" | "full" | "unknown";

/** From this share of the limit on, the bar turns yellow. */
const WARN_FROM = 0.8;

export const count = (n: number): string => n.toLocaleString("tr-TR");

/** Spent share of the limit (0–1); null when either side is unknown. */
export function usedShare(u: ProviderUsage): number | null {
  if (u.limit === null || u.limit <= 0) return null;
  const used = u.used ?? (u.remaining === null ? null : u.limit - u.remaining);
  return used === null ? null : Math.min(1, Math.max(0, used / u.limit));
}

export function usageLevel(u: ProviderUsage): UsageLevel {
  if (u.remaining !== null && u.remaining <= 0) return "full";
  const share = usedShare(u);
  if (share === null) return "unknown";
  return share >= 1 ? "full" : share >= WARN_FROM ? "warn" : "normal";
}

export function usageLevelLabel(u: ProviderUsage): string {
  switch (usageLevel(u)) {
    case "full":
      return u.period === "credits" ? "Kredi bitti" : "Kota doldu";
    case "warn":
      return "Azalıyor";
    case "normal":
      return "Yeterli";
    default:
      return u.remaining === null ? "Sınır bilinmiyor" : "Kredi var";
  }
}

const PERIOD: Readonly<Record<ProviderUsage["period"], string>> = { day: "günlük", month: "aylık", credits: "kredi" };
export const periodLabel = (u: ProviderUsage): string => PERIOD[u.period];

/** The main numbers: "42 / 500 kullanıldı · 458 kaldı", "87 kredi kaldı", "Bugün 12 sorgu". */
export function usageNumbers(u: ProviderUsage): string {
  if (u.limit !== null) {
    const parts = [
      u.used === null ? `Sınır ${count(u.limit)}` : `${count(u.used)} / ${count(u.limit)} kullanıldı`,
      u.remaining === null ? null : `${count(u.remaining)} kaldı`,
    ];
    return parts.filter(Boolean).join(" · ");
  }
  if (u.period === "credits") return u.remaining === null ? "Kalan kredi henüz okunmadı" : `${count(u.remaining)} kredi kaldı`;
  if (u.remaining !== null) return `${count(u.remaining)} kaldı`;
  if (u.period === "month" && u.used !== null) return `Bu ay ${count(u.used)} sorgu`;
  return `Bugün ${count(u.used ?? u.requests_today)} sorgu`;
}

/** Short form for the analysis page: "42/500", "87 kredi", "bugün 12". */
export function usageShort(u: ProviderUsage): string {
  if (u.limit !== null && u.used !== null) return `${count(u.used)}/${count(u.limit)}`;
  if (u.period === "credits") return u.remaining === null ? "okunmadı" : `${count(u.remaining)} kredi`;
  if (u.remaining !== null) return `${count(u.remaining)} kaldı`;
  return u.period === "month" && u.used !== null ? `bu ay ${count(u.used)}` : `bugün ${count(u.used ?? u.requests_today)}`;
}

export function renewalText(u: ProviderUsage): string {
  return `Yenilenme: ${resetText(u.resets_at) ?? "bilinmiyor"}`;
}

/** Requests a list needs per provider: about one per IOC the provider supports. */
export function queriesPerProvider(iocs: readonly string[], iocType: IocType = "auto"): ReadonlyMap<ProviderId, number> {
  const needed = new Map<ProviderId, number>();
  for (const ioc of iocs) {
    const kind = detectIocKind(ioc);
    if (!kind || (iocType !== "auto" && iocType !== kind)) continue;
    for (const p of PROVIDERS) {
      if (p.supports.includes(groupOf(kind))) needed.set(p.id, (needed.get(p.id) ?? 0) + 1);
    }
  }
  return needed;
}

export interface Shortfall {
  provider: ProviderId;
  name: string;
  needed: number;
  remaining: number;
}

/** Providers in use whose known remainder is below the estimate. */
export function shortfalls(
  iocs: readonly string[],
  iocType: IocType,
  usage: readonly ProviderUsage[] | null,
  inUse: ReadonlySet<string> | null,
): Shortfall[] {
  if (!usage || !inUse) return [];
  const needed = queriesPerProvider(iocs, iocType);
  return usage.flatMap((u) => {
    const n = needed.get(u.provider) ?? 0;
    return inUse.has(u.provider) && u.remaining !== null && n > u.remaining
      ? [{ provider: u.provider, name: u.name, needed: n, remaining: Math.max(0, u.remaining) }]
      : [];
  });
}
