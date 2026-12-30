import { adminLevel } from "@/auth/adminLevel";
import { AuditTab } from "@/components/admin/AuditTab";
import { useUrlParams } from "@/hooks/useUrlParams";

import { AdminPage } from "./AdminPage";

/** Denetim kaydı; süzgeçler, sayfa ve hesap adreste tutulur. */
export function AuditPage() {
  const [params, setParams] = useUrlParams();
  return (
    <AdminPage title="Denetim kaydı">
      {({ users, actor }) => (
        <AuditTab users={users} params={params} setParams={setParams} level={adminLevel(actor) ?? "manager"} />
      )}
    </AdminPage>
  );
}
