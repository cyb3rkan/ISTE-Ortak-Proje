import { usePanel } from "@/components/layout/navigation";

import { DashboardPage } from "./DashboardPage";
import { OverviewPage } from "./admin/OverviewPage";
import { SystemPage } from "./admin/SystemPage";

/** `/` — each administrator level has its own home page. */
export function HomePage() {
  const panel = usePanel();
  if (panel === "manager") return <OverviewPage />;
  if (panel === "system") return <SystemPage />;
  return <DashboardPage />;
}
