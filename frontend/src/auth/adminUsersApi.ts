/**
 * Yönetici kullanıcı yönetimi — `/admin/users` (yalnızca admin rolü).
 *
 * Sözleşme: docs/tr/security/accounts-api-contract.md. Yetki kontrolünün
 * tamamı backend'dedir (admin JWT, kendi hesabını değiştirememe, admin
 * hesaplarının yalnızca Sistem Yöneticisine açık olması); bu modül yalnızca
 * istekleri gönderir ve yanıtları doğrular.
 */

import { ApiError, apiDownload, apiRequest, describeError } from "@/lib/api";
import { waitText } from "@/lib/format";
import { problemCode } from "./accountApi";
import type {
  AdminUser,
  AssignableRole,
  AuditEntry,
  AuditFilterQuery,
  AuditPage,
  AuditQuery,
  MfaResetResult,
} from "./authTypes";

/** Yönetim uçlarının hata kodları için sabit Türkçe metinler. */
const ERROR_TEXT: Readonly<Record<string, string>> = {
  "system-admin-required": "Bu işlemi yalnızca Sistem Yöneticisi yapabilir.",
  "manager-admin-required": "Bu işlemi yalnızca Yönetici yapabilir.",
  "admin-protected": "Yönetici hesaplarını yalnızca Sistem Yöneticisi değiştirebilir.",
  "password-reset-not-allowed":
    "Parola sıfırlama e-postası gönderilmedi: hesap pasif ya da e-posta adresi doğrulanmamış.",
  "registration-locked": "Yeni kayıtlar sunucu ayarlarında kapalı; panelden açılamaz.",
  "email-not-configured": "Sunucuda e-posta gönderimi ayarlanmamış; e-posta gönderilmedi.",
  "mfa-required": "Bu işlem için iki aşamalı doğrulamayla giriş yapın.",
  "mfa-state": "Bu hesapta sıfırlanacak iki aşamalı doğrulama yok.",
};

/** Yönetim işlemi hatasının kullanıcıya gösterilecek metni. */
export function describeAdminError(err: unknown): string {
  const code = err instanceof ApiError ? problemCode(err.problem?.type) : null;
  return (code !== null && Object.hasOwn(ERROR_TEXT, code) ? ERROR_TEXT[code] : null) ?? describeError(err);
}

/**
 * Parola sıfırlama e-postasında 429 iki nedenle gelir (sık istek veya hesabın
 * kod sınırı) ve yanıt hangisi olduğunu ayırt ettirmez; metin ikisini de söyler.
 */
export function describePasswordResetError(err: unknown): string {
  if (!(err instanceof ApiError) || err.status !== 429) return describeAdminError(err);
  const seconds = err.problem?.retry_after_seconds;
  const wait = typeof seconds === "number" && seconds > 0 ? `${waitText(seconds)} sonra` : "Biraz sonra";
  return `E-posta gönderilmedi: çok sık istek yapılmış, bu hesaba kısa süre önce kod gönderilmiş ya da günlük kod hakkı dolmuş olabilir. ${wait} tekrar deneyin; yine olmazsa yarın deneyin.`;
}

function isAdminUser(value: unknown): value is AdminUser {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.id === "number" &&
    typeof v.username === "string" &&
    typeof v.email === "string" &&
    typeof v.role === "string" &&
    typeof v.email_verified === "boolean" &&
    typeof v.is_active === "boolean" &&
    (v.requested_role === null || typeof v.requested_role === "string") &&
    typeof v.created_at === "string" &&
    // Added fields: absent on older backends, typed when present.
    (v.mfa_enabled === undefined || typeof v.mfa_enabled === "boolean") &&
    (v.last_login_at === undefined || v.last_login_at === null || typeof v.last_login_at === "string")
  );
}

function expectUser(value: unknown): AdminUser {
  if (!isAdminUser(value)) {
    throw new ApiError("Sunucudan beklenmeyen bir kullanıcı yanıtı alındı.", 200, null);
  }
  return value;
}

/** GET /admin/users */
export async function listAdminUsers(signal?: AbortSignal): Promise<AdminUser[]> {
  const result = await apiRequest<unknown>("/admin/users", { signal });
  const users = (result as { users?: unknown } | null)?.users;
  if (!Array.isArray(users)) {
    throw new ApiError("Sunucudan beklenmeyen bir kullanıcı listesi alındı.", 200, null);
  }
  return users.map(expectUser);
}

function checkId(userId: number): void {
  if (!Number.isSafeInteger(userId) || userId < 1) {
    throw new ApiError("Geçersiz kullanıcı kimliği.", 0, null);
  }
}

function userPath(userId: number, action: string): string {
  checkId(userId);
  return `/admin/users/${userId}/${action}`;
}

/** POST /admin/users/{id}/role — bekleyen SOC talebini de kapatır. */
export async function setUserRole(userId: number, role: AssignableRole): Promise<AdminUser> {
  return expectUser(
    await apiRequest<unknown>(userPath(userId, "role"), { method: "POST", body: { role } }),
  );
}

/** POST /admin/users/{id}/role-request — SOC talebini onayla / reddet. */
export async function decideRoleRequest(
  userId: number,
  decision: "approve" | "reject",
): Promise<AdminUser> {
  return expectUser(
    await apiRequest<unknown>(userPath(userId, "role-request"), {
      method: "POST",
      body: { decision },
    }),
  );
}

/**
 * POST /admin/users/{id}/status — hesabı etkinleştir / pasifleştir. `reason`
 * denetim kaydına yazılır; boşsa gönderilmez.
 */
export async function setUserActive(userId: number, isActive: boolean, reason = ""): Promise<AdminUser> {
  const text = reason.trim();
  return expectUser(
    await apiRequest<unknown>(userPath(userId, "status"), {
      method: "POST",
      body: { is_active: isActive, ...(text ? { reason: text } : {}) },
    }),
  );
}

/**
 * DELETE /admin/users/{id} — the username is held for a day afterwards,
 * unless `releaseUsername` frees it at once.
 */
export async function deleteUser(userId: number, releaseUsername = false): Promise<void> {
  checkId(userId);
  const query = releaseUsername ? "?release_username=true" : "";
  await apiRequest<unknown>(`/admin/users/${userId}${query}`, { method: "DELETE" });
}

/** POST /admin/users/{id}/sessions/revoke — hesabın bütün oturumlarını kapatır. */
export async function revokeUserSessions(userId: number): Promise<void> {
  await apiRequest<unknown>(userPath(userId, "sessions/revoke"), { method: "POST" });
}

/** POST /admin/users/{id}/password-reset — 202: gönderim başladı, teslim kanıtı değil. */
export async function sendPasswordReset(userId: number): Promise<void> {
  await apiRequest<unknown>(userPath(userId, "password-reset"), { method: "POST" });
}

/** POST /admin/users/{id}/mfa/reset — bilinmeyen teslim durumu "gönderilmedi" sayılır. */
export async function resetUserMfa(userId: number): Promise<MfaResetResult> {
  const result = await apiRequest<unknown>(userPath(userId, "mfa/reset"), { method: "POST" });
  const delivery = (result as { email_delivery?: unknown } | null)?.email_delivery;
  return { email_delivery: delivery === "configured" ? "configured" : "not_configured" };
}

function isAuditEntry(value: unknown): value is AuditEntry {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  const nullableNumber = (x: unknown) => x === null || typeof x === "number";
  return (
    typeof v.id === "number" &&
    typeof v.at === "string" &&
    typeof v.actor === "string" &&
    nullableNumber(v.actor_account_id) &&
    nullableNumber(v.target_id) &&
    typeof v.action === "string" &&
    (v.detail === null || typeof v.detail === "string") &&
    (v.target_username === undefined || v.target_username === null || typeof v.target_username === "string") &&
    (v.target_exists === undefined || typeof v.target_exists === "boolean")
  );
}

function appendAuditFilters(query: URLSearchParams, q: AuditFilterQuery): void {
  for (const action of q.actions ?? []) query.append("action", action);
  if (q.accountId !== undefined) {
    checkId(q.accountId);
    query.set("account_id", String(q.accountId));
  }
  if (q.since) query.set("since", q.since);
  if (q.until) query.set("until", q.until);
}

export interface AuditExport {
  blob: Blob;
  /** Only the newest matching rows are in the file. */
  truncated: boolean;
  /** Rows that match the filters; null when the server did not say. */
  total: number | null;
}

/** GET /admin/audit/export — system administrator only. */
export async function exportAudit(q: AuditFilterQuery): Promise<AuditExport> {
  const query = new URLSearchParams();
  appendAuditFilters(query, q);
  const suffix = query.toString();
  const { blob, headers } = await apiDownload(`/admin/audit/export${suffix ? `?${suffix}` : ""}`, "text/csv");
  const total = Number.parseInt(headers.get("X-Audit-Export-Total") ?? "", 10);
  return {
    blob,
    truncated: headers.get("X-Audit-Export-Truncated") === "true",
    total: Number.isFinite(total) ? total : null,
  };
}

/** GET /admin/audit — newest first; filters are validated by the backend (422). */
export async function listAudit(q: AuditQuery, signal?: AbortSignal): Promise<AuditPage> {
  const { limit, offset } = q;
  const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  appendAuditFilters(query, q);
  const result = await apiRequest<unknown>(`/admin/audit?${query.toString()}`, { signal });
  const v = (result ?? {}) as Record<string, unknown>;
  if (!Array.isArray(v.entries) || !v.entries.every(isAuditEntry) || typeof v.total !== "number") {
    throw new ApiError("Sunucudan beklenmeyen bir denetim kaydı yanıtı alındı.", 200, null);
  }
  return {
    entries: v.entries as AuditEntry[],
    total: v.total,
    limit: typeof v.limit === "number" ? v.limit : limit,
    offset: typeof v.offset === "number" ? v.offset : offset,
  };
}
