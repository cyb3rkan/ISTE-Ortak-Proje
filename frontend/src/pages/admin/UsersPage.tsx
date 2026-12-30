/**
 * Kullanıcılar — `/admin/users` (Yönetici). Yönetici hesapları listede salt
 * okunurdur. Panel eskiden bu adreste sekmeliydi: `?tab=…` bağlantıları ve
 * Sistem Yöneticisinin eski bağlantıları yeni sayfalara gönderilir.
 */
import { Navigate, useNavigate } from "react-router";

import type { AdminLevel } from "@/auth/adminLevel";
import { UsersTab } from "@/components/admin/UsersTab";
import type { FilterOptions } from "@/components/admin/userFilters";
import { usePanel } from "@/components/layout/navigation";
import { useUrlParams, type ParamsUpdater } from "@/hooks/useUrlParams";

import { AdminPage } from "./AdminPage";

const OPTIONS: FilterOptions = { roles: ["user", "analyst", "admin"], requests: true };

/** Where an old panel address leads; null when it is this page's own address. */
export function legacyTarget(level: AdminLevel, params: URLSearchParams): string | null {
  const tab = params.get("tab");
  if (level === "manager" && tab === null) return null;
  const rest = new URLSearchParams(params);
  rest.delete("tab");
  const to = (path: string) => (rest.size > 0 ? `${path}?${rest.toString()}` : path);

  if (tab === "audit") return to("/admin/audit");
  if (tab === "users" || tab === null) {
    if (level === "manager") return to("/admin/users");
    if (rest.get("role") !== "admin") return to("/admin/accounts");
    rest.delete("role");
    return to("/admin/managers");
  }
  return tab === "announcement" && level === "manager" ? "/admin/announcement" : "/";
}

export function withoutUser(params: URLSearchParams): URLSearchParams {
  const next = new URLSearchParams(params);
  next.delete("user");
  return next;
}

export function UsersPage() {
  const panel = usePanel();
  const [params, setParams] = useUrlParams();
  const target = panel ? legacyTarget(panel, params) : null;
  if (target !== null) return <Navigate to={target} replace />;
  return <UserList params={params} setParams={setParams} />;
}

function UserList({ params, setParams }: { params: URLSearchParams; setParams: ParamsUpdater }) {
  const navigate = useNavigate();
  return (
    <AdminPage title="Kullanıcılar">
      {({ users, actor, onUpdated, onDeleted }) => (
        <UsersTab
          users={users}
          actor={actor}
          options={OPTIONS}
          params={params}
          setParams={setParams}
          onUpdated={onUpdated}
          onDeleted={onDeleted}
          onShowAudit={(id) => navigate(`/admin/audit?account=${id}`)}
        />
      )}
    </AdminPage>
  );
}
