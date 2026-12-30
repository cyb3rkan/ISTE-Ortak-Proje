/**
 * Hesap listesinin filtreleri; adreste `q`, `role`, `status`, `page`
 * ve açık hesap için `user` olarak tutulur.
 */
import type { AdminUser } from "@/auth/authTypes";

export type StatusFilter = "all" | "pending" | "active" | "inactive" | "unverified";
export type RoleFilter = "all" | "user" | "analyst" | "admin";

export interface UserFilters {
  q: string;
  role: RoleFilter;
  status: StatusFilter;
  page: number;
}

export const USERS_PAGE_SIZE = 25;

/** What one account page offers; a value it does not offer counts as "all". */
export interface FilterOptions {
  roles: readonly RoleFilter[];
  /** SOC requests are the manager's; the system administrator does not see them. */
  requests: boolean;
}

const STATUS = new Set<string>(["all", "pending", "active", "inactive", "unverified"]);

function positiveInt(raw: string | null): number | null {
  if (!raw || !/^\d{1,9}$/.test(raw)) return null;
  const n = Number(raw);
  return n >= 1 ? n : null;
}

export function userFiltersFromParams(p: URLSearchParams, options: FilterOptions): UserFilters {
  const wanted = p.get("status") ?? "all";
  const status = wanted === "pending" && !options.requests ? "all" : wanted;
  const role = p.get("role") ?? "all";
  return {
    q: (p.get("q") ?? "").slice(0, 254),
    role: options.roles.find((r) => r === role) ?? "all",
    status: STATUS.has(status) ? (status as StatusFilter) : "all",
    page: positiveInt(p.get("page")) ?? 1,
  };
}

export function selectedUserFromParams(p: URLSearchParams): number | null {
  return positiveInt(p.get("user"));
}

export function userFiltersToParams(base: URLSearchParams, f: UserFilters): URLSearchParams {
  const p = new URLSearchParams(base);
  const set = (key: string, value: string | null) => (value ? p.set(key, value) : p.delete(key));
  set("q", f.q || null);
  set("role", f.role === "all" ? null : f.role);
  set("status", f.status === "all" ? null : f.status);
  set("page", f.page > 1 ? String(f.page) : null);
  return p;
}

export function matchesUser(u: AdminUser, f: UserFilters): boolean {
  const q = f.q.trim().toLocaleLowerCase("tr-TR");
  if (q && !`${u.username} ${u.email}`.toLocaleLowerCase("tr-TR").includes(q)) return false;
  if (f.role !== "all" && u.role !== f.role) return false;
  switch (f.status) {
    case "pending":
      return !!u.requested_role;
    case "active":
      return u.is_active;
    case "inactive":
      return !u.is_active;
    case "unverified":
      return !u.email_verified;
    default:
      return true;
  }
}

/** Bekleyen talepler önce, sonra hesap numarası. */
export function sortUsers(users: readonly AdminUser[]): AdminUser[] {
  return [...users].sort((a, b) => Number(!!b.requested_role) - Number(!!a.requested_role) || a.id - b.id);
}
