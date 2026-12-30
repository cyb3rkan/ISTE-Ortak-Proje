/**
 * Provider kullanımı. Sözleşme: docs/tr/security/accounts-api-contract.md
 * ("Provider kullanımı"). Bilinmeyen değer `null` gelir ve öyle kalır; 0 değildir.
 */
import { ApiError, apiRequest } from "@/lib/api";
import type { ProviderId } from "@/lib/providerCatalog";

export type UsagePeriod = "day" | "month" | "credits";

export interface ProviderUsage {
  provider: ProviderId;
  name: string;
  key_configured: boolean;
  used: number | null;
  limit: number | null;
  remaining: number | null;
  period: UsagePeriod;
  resets_at: string | null;
  /** "counted": our own count, blind to what the key spends elsewhere. */
  source: "provider" | "counted" | null;
  measured_at: string | null;
  requests_today: number;
}

export interface UsageRefresh {
  usage: ProviderUsage;
  /** False: the server answered from its stored value (10-minute limit). */
  refreshed: boolean;
  next_refresh_at: string | null;
}

export interface UserUsage {
  id: number;
  day: string;
  providers: { provider: string; requests_today: number; requests_this_month: number }[];
  ai_comments_today: number;
}

/** Providers whose real quota the server can read on request. */
export type RefreshableProvider = "virustotal" | "zerobounce";
export const REFRESHABLE: readonly RefreshableProvider[] = ["virustotal", "zerobounce"];

const PROVIDERS: ReadonlySet<unknown> = new Set(["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"]);
const PERIODS: ReadonlySet<unknown> = new Set(["day", "month", "credits"]);
const SOURCES: ReadonlySet<unknown> = new Set(["provider", "counted", null]);

type Rec = Record<string, unknown>;
const record = (value: unknown): Rec => (value && typeof value === "object" ? (value as Rec) : {});
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const isText = (v: unknown): v is string => typeof v === "string";

function unexpected(): ApiError {
  return new ApiError("Sunucudan beklenmeyen bir kullanım yanıtı alındı.", 200, null);
}

function readUsage(value: unknown): ProviderUsage {
  const v = record(value);
  if (
    !PROVIDERS.has(v.provider) || !isText(v.name) || typeof v.key_configured !== "boolean" ||
    ![v.used, v.limit, v.remaining].every((n) => n === null || isCount(n)) ||
    !PERIODS.has(v.period) || !SOURCES.has(v.source) || !isCount(v.requests_today) ||
    ![v.resets_at, v.measured_at].every((t) => t === null || isText(t))
  ) {
    throw unexpected();
  }
  return value as ProviderUsage;
}

/** GET /me/provider-usage — a background read; the server asks no provider. */
export async function getProviderUsage(signal?: AbortSignal): Promise<ProviderUsage[]> {
  const body = record(await apiRequest<unknown>("/me/provider-usage", { signal, skipAuthRefresh: true }));
  if (!Array.isArray(body.providers)) throw unexpected();
  return body.providers.map(readUsage);
}

/**
 * POST /me/provider-usage/{provider}/refresh — the server reads the quota from
 * the provider, at most once in 10 minutes. `background`: not a user's click,
 * so it must not renew the session.
 */
export async function refreshProviderUsage(provider: RefreshableProvider, background: boolean): Promise<UsageRefresh> {
  const body = record(
    await apiRequest<unknown>(`/me/provider-usage/${provider}/refresh`, { method: "POST", skipAuthRefresh: background }),
  );
  const { refreshed, next_refresh_at: next } = body;
  if (typeof refreshed !== "boolean" || !(next === null || isText(next))) throw unexpected();
  return { usage: readUsage(body), refreshed, next_refresh_at: next };
}

/** GET /admin/users/{id}/usage — managers only; carries no IOC and no key. */
export async function getUserUsage(userId: number, signal?: AbortSignal): Promise<UserUsage> {
  const body = record(await apiRequest<unknown>(`/admin/users/${userId}/usage`, { signal }));
  const rows = body.providers;
  if (
    !isCount(body.id) || !isText(body.day) || !isCount(body.ai_comments_today) || !Array.isArray(rows) ||
    !rows.every((r) => isText(record(r).provider) && isCount(record(r).requests_today) && isCount(record(r).requests_this_month))
  ) {
    throw unexpected();
  }
  return body as unknown as UserUsage;
}
