import { useNavigate } from "react-router";

import { OverviewTab } from "@/components/admin/OverviewTab";

import { AdminPage } from "./AdminPage";

/** Yönetici'nin ana sayfası: bekleyen SOC talepleri ve hesap özeti. */
export function OverviewPage() {
  const navigate = useNavigate();
  return (
    <AdminPage title="Genel bakış">
      {({ users, onUpdated }) => (
        <OverviewTab
          users={users}
          onUpdated={onUpdated}
          onShowUsers={(status) => navigate(status === "all" ? "/admin/users" : `/admin/users?status=${status}`)}
          onShowAudit={() => navigate("/admin/audit")}
        />
      )}
    </AdminPage>
  );
}
