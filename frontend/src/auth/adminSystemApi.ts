/**
 * Sistem yönetimi (yalnızca `system`) ve duyuru uçları.
 * Sözleşme: docs/tr/security/accounts-api-contract.md. Yetki backend'dedir.
 */
import { ApiError, apiRequest } from "@/lib/api";
import type { Announcement, AnnouncementInput, EmailDelivery, RegistrationSetting, SystemStatus } from "./authTypes";

type Rec = Record<string, unknown>;

function record(value: unknown): Rec {
  return value && typeof value === "object" ? (value as Rec) : {};
}

function unexpected(what: string): ApiError {
  return new ApiError(`Sunucudan beklenmeyen bir ${what} yanıtı alındı.`, 200, null);
}

function isRegistration(value: unknown): value is RegistrationSetting {
  const v = record(value);
  return typeof v.enabled === "boolean" && typeof v.locked_by_server === "boolean";
}

function isDelivery(value: unknown): value is EmailDelivery {
  return value === "configured" || value === "not_configured";
}

function isSystemStatus(value: unknown): value is SystemStatus {
  const v = record(value);
  return (
    typeof v.version === "string" &&
    typeof v.uptime_seconds === "number" &&
    (v.schema_version === null || typeof v.schema_version === "number") &&
    typeof v.database_size_bytes === "number" &&
    Array.isArray(v.providers) &&
    v.providers.every((p) => typeof record(p).name === "string" && typeof record(p).configured === "boolean") &&
    typeof v.ai_enabled === "boolean" &&
    isDelivery(v.email_delivery) &&
    typeof v.admin_mfa_required === "boolean" &&
    isRegistration(v.registration) &&
    typeof record(v.cache).entries === "number" &&
    !!v.accounts_by_role &&
    Object.values(record(v.accounts_by_role)).every((n) => typeof n === "number")
  );
}

/** GET /admin/system */
export async function getSystemStatus(signal?: AbortSignal): Promise<SystemStatus> {
  const result = await apiRequest<unknown>("/admin/system", { signal });
  if (!isSystemStatus(result)) throw unexpected("sistem özeti");
  return result;
}

/** PUT /admin/settings/registration */
export async function setRegistrationEnabled(enabled: boolean): Promise<RegistrationSetting> {
  const result = await apiRequest<unknown>("/admin/settings/registration", { method: "PUT", body: { enabled } });
  if (!isRegistration(result)) throw unexpected("kayıt ayarı");
  return result;
}

function readAnnouncement(result: unknown): Announcement | null {
  const value = record(result).announcement;
  if (value === null) return null;
  const v = record(value);
  if (
    typeof v.message !== "string" ||
    typeof v.level !== "string" ||
    typeof v.updated_at !== "string" ||
    !(v.expires_at === null || typeof v.expires_at === "string")
  ) {
    throw unexpected("duyuru");
  }
  return { message: v.message, level: v.level, updated_at: v.updated_at, expires_at: v.expires_at };
}

/**
 * GET /announcement — `background`: 401 alınırsa oturum yenilenmez. Başarısız
 * bir yenileme oturumu düşürür; arka plan sorgusu bunu tetiklememelidir.
 */
export async function getAnnouncement(
  opts: { signal?: AbortSignal; background?: boolean } = {},
): Promise<Announcement | null> {
  return readAnnouncement(
    await apiRequest<unknown>("/announcement", { signal: opts.signal, skipAuthRefresh: opts.background }),
  );
}

/** PUT /admin/announcement — önceki duyurunun yerine geçer. */
export async function publishAnnouncement(input: AnnouncementInput): Promise<Announcement> {
  const saved = readAnnouncement(await apiRequest<unknown>("/admin/announcement", { method: "PUT", body: input }));
  if (!saved) throw unexpected("duyuru");
  return saved;
}

/** DELETE /admin/announcement — false: kaldırılacak duyuru yoktu. */
export async function clearAnnouncement(): Promise<boolean> {
  return record(await apiRequest<unknown>("/admin/announcement", { method: "DELETE" })).cleared === true;
}
