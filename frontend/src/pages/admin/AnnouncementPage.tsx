import { AnnouncementTab } from "@/components/admin/AnnouncementTab";

import { AdminPage } from "./AdminPage";

/** Duyuru yazma ve kaldırma (yalnızca Yönetici). */
export function AnnouncementPage() {
  return <AdminPage title="Duyuru">{() => <AnnouncementTab />}</AdminPage>;
}
