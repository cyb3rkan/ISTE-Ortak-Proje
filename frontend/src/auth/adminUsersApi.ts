/**
 * Yönetici kullanıcı yönetimi — `/admin/users` (yalnızca admin rolü).
 *
 * Sözleşme: docs/tr/security/accounts-api-contract.md. Yetki kontrolünün
 * tamamı backend'dedir (admin JWT, kendi hesabını değiştirememe, admin
 * hesaplarının yalnızca başlangıç yöneticisine açık olması); bu modül yalnızca
 * istekleri gönderir ve yanıtları doğrular.
 */

import { ApiError, apiRequest } from "@/lib/api";
import type { AdminUser, AssignableRole, AuditEntry, AuditPage, AuditQuery } from "./authTypes";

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

/** POST /admin/users/{id}/status — hesabı etkinleştir / pasifleştir. */
export async function setUserActive(userId: number, isActive: boolean): Promise<AdminUser> {
  return expectUser(
    await apiRequest<unknown>(userPath(userId, "status"), {
      method: "POST",
      body: { is_active: isActive },
    }),
  );
}

/** DELETE /admin/users/{id} — the username is held for a day afterwards. */
export async function deleteUser(userId: number): Promise<void> {
  checkId(userId);
  await apiRequest<unknown>(`/admin/users/${userId}`, { method: "DELETE" });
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

/** GET /admin/audit — newest first; filters are validated by the backend (422). */
export async function listAudit(q: AuditQuery, signal?: AbortSignal): Promise<AuditPage> {
  const { limit, offset } = q;
  const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  for (const action of q.actions ?? []) query.append("action", action);
  if (q.accountId !== undefined) {
    checkId(q.accountId);
    query.set("account_id", String(q.accountId));
  }
  if (q.since) query.set("since", q.since);
  if (q.until) query.set("until", q.until);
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
