import { useAuth } from "@/auth/useAuth";
import { SystemTab } from "@/components/admin/SystemTab";

import { AdminHeader } from "./AdminPage";

/** Sistem Yöneticisinin ana sayfası: sistem durumu. */
export function SystemPage() {
  const { user } = useAuth();
  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <AdminHeader title="Sistem" />
      <SystemTab username={user?.username ?? ""} />
    </div>
  );
}
