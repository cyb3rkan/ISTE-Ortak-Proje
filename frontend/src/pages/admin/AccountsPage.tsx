/**
 * Sistem Yöneticisinin iki hesap sayfası: Yöneticiler (`/admin/managers`) ve
 * Hesaplar (`/admin/accounts`, normal ve SOC hesapları). Rolü değişen hesap
 * bulunduğu sayfadan çıkar; öbür sayfanın hesabını açan bir adres o sayfaya
 * gönderilir.
 */
import { useEffect, useRef } from "react";
import { Navigate, useNavigate } from "react-router";

import type { AdminUser } from "@/auth/authTypes";
import { ManagerMissingWarning, useAdminMfaRequired } from "@/components/admin/ManagerCoverage";
import { UsersTab } from "@/components/admin/UsersTab";
import { selectedUserFromParams, type FilterOptions } from "@/components/admin/userFilters";
import { useUrlParams } from "@/hooks/useUrlParams";

import { AdminPage, type AdminPageContext } from "./AdminPage";
import { withoutUser } from "./UsersPage";

type Kind = "managers" | "accounts";

const PAGES: Readonly<Record<Kind, { title: string; other: string; options: FilterOptions }>> = {
  managers: { title: "Yöneticiler", other: "/admin/accounts", options: { roles: [], requests: false } },
  accounts: { title: "Hesaplar", other: "/admin/managers", options: { roles: ["user", "analyst"], requests: false } },
};

export function AccountsPage({ kind }: { kind: Kind }) {
  return <AdminPage title={PAGES[kind].title}>{(context) => <AccountList kind={kind} {...context} />}</AdminPage>;
}

function AccountList({ kind, users, actor, onUpdated, onDeleted, focusNotice }: AdminPageContext & { kind: Kind }) {
  const { other, options } = PAGES[kind];
  const navigate = useNavigate();
  const [params, setParams] = useUrlParams();
  const mfaRequired = useAdminMfaRequired();
  const belongs = (u: AdminUser) => (u.role === "admin") === (kind === "managers");

  // An account that just left this list closes its panel here instead of
  // pulling the administrator over to the other page.
  const moved = useRef<number | null>(null);
  const selectedId = selectedUserFromParams(params);
  useEffect(() => {
    if (selectedId === null) moved.current = null;
  }, [selectedId]);

  const selected = users.find((u) => u.id === selectedId);
  if (selected && !belongs(selected) && moved.current !== selected.id) {
    return <Navigate to={`${other}?user=${selected.id}`} replace />;
  }

  function leave() {
    setParams(withoutUser);
    focusNotice();
  }

  return (
    <div className="space-y-4">
      {mfaRequired !== null ? <ManagerMissingWarning users={users} mfaRequired={mfaRequired} /> : null}
      <UsersTab
        users={users.filter(belongs)}
        actor={actor}
        options={options}
        params={params}
        setParams={setParams}
        onUpdated={(updated, message) => {
          const stays = belongs(updated);
          if (!stays) moved.current = updated.id;
          onUpdated(updated, message);
          if (!stays) leave();
        }}
        onDeleted={(deleted) => {
          onDeleted(deleted);
          leave();
        }}
        onShowAudit={(id) => navigate(`/admin/audit?account=${id}`)}
      />
    </div>
  );
}
