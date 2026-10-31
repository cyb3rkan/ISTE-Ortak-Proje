/**
 * Yönetici kullanıcı yönetimi — `/admin/users` (yalnızca admin rolü).
 *
 * Sözleşme: docs/tr/security/accounts-api-contract.md. Yetki kontrolünün
 * tamamı backend'dedir (admin JWT, kendi hesabını değiştirememe, admin
 * hesaplarının yalnızca başlangıç yöneticisine açık olması); bu modül yalnızca
 * istekleri gönderir ve yanıtları doğrular.
 */

import { ApiError, apiRequest } from "@/lib/api";
import type { AdminUser, AssignableRole } from "./authTypes";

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
    typeof v.created_at === "string"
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

function userPath(userId: number, action: string): string {
  if (!Number.isSafeInteger(userId) || userId < 1) {
    throw new ApiError("Geçersiz kullanıcı kimliği.", 0, null);
  }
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
