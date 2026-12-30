/**
 * What a provider means for the signed-in user: their own key state when it
 * is known (strict own-key mode), otherwise the server's configuration.
 */
import type { ProviderKey } from "@/auth/providerKeysApi";
import { API_KEYS_NAV_ITEM } from "@/components/layout/navigation";
import { findProviderByName } from "@/lib/providerCatalog";
import type { ProviderInfo } from "@/lib/providerCatalog";
import type { ProviderStatusDTO } from "@/types/api";

export type ChipTone = "ok" | "warn" | "off";

export interface KeyChip {
  tone: ChipTone;
  label: string;
}

/** "API Key'lerim", opened at the provider (the page scrolls to it). */
export function apiKeysHref(info: ProviderInfo | undefined): string {
  return info ? `${API_KEYS_NAV_ITEM.to}#provider-${info.id}` : API_KEYS_NAV_ITEM.to;
}

export function keyChip(key: ProviderKey): KeyChip {
  switch (key.status) {
    case "verified":
      return { tone: "ok", label: "Aktif · key doğrulandı" };
    case "saved_unverified":
      return { tone: "warn", label: "Doğrulanmadı · doğrula" };
    case "not_configured":
      return { tone: "off", label: "Devre dışı · key ekle" };
    default:
      // invalid / permission_denied / rate_limited / provider_unreachable
      return { tone: "warn", label: "Sorunlu · kontrol et" };
  }
}

/** Is this provider answering for the user? */
export function isActive(provider: ProviderStatusDTO, keys: readonly ProviderKey[] | null): boolean {
  const info = findProviderByName(provider.name);
  if (keys) return !!info && keys.some((k) => k.provider === info.id && k.status === "verified");
  return provider.configured && provider.enabled;
}

export const CHIP_CLASS: Readonly<Record<ChipTone, string>> = {
  ok: "border-green-400/35 bg-green-400/[0.12] text-green-300",
  warn: "border-yellow-400/35 bg-yellow-400/10 text-yellow-300",
  off: "border-slate-400/30 bg-slate-400/[0.08] text-slate-300",
};
