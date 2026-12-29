/**
 * Yönetici seviyesi (`user.admin_level`; sözleşme: "Yönetici seviyeleri").
 *
 *  - `system`  → Sistem Yöneticisi (env tabanlı başlangıç yöneticisi)
 *  - `manager` → Yönetici (veritabanındaki `admin` hesapları)
 *
 * Alan eksik veya tanınmıyorsa daha az yetkili seviye (`manager`) varsayılır.
 * Seviye yalnızca neyin gösterileceğini belirler; yetkiyi sunucu denetler.
 */
import type { AuthUser } from "./authTypes";
import { roleLabel } from "./roleLabels";

export type AdminLevel = "system" | "manager";

type LevelFields = Pick<AuthUser, "role" | "admin_level">;

/** Oturumun yönetici seviyesi; yönetici değilse null. */
export function adminLevel(user: LevelFields | null | undefined): AdminLevel | null {
  if (user?.role !== "admin") return null;
  return user.admin_level === "system" ? "system" : "manager";
}

export function isSystemAdmin(user: LevelFields | null | undefined): boolean {
  return adminLevel(user) === "system";
}

/** Oturumdaki hesabın etiketi. Listedeki hesaplar için `roleLabel` kullanılır. */
export function sessionRoleLabel(user: LevelFields): string {
  return isSystemAdmin(user) ? "Sistem Yöneticisi" : roleLabel(user.role);
}
