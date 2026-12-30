/**
 * Pages by role. An administrator who opens a user page, or a page of the
 * other level, is sent to their own home page before that page mounts, so
 * its requests are never sent. The server enforces the role either way.
 */
import { useEffect, useRef, type ReactNode } from "react";
import { Navigate, useLocation, useNavigate } from "react-router";

import type { AdminLevel } from "@/auth/adminLevel";
import { useAuth } from "@/auth/useAuth";
import { EmptyState } from "@/components/common/EmptyState";
import { config } from "@/lib/config";

import { usePanel } from "./navigation";

/** Analysis, provider and key pages: not for administrators of either level. */
export function UserRoute({ children }: { children: ReactNode }) {
  return usePanel() ? <Navigate to="/" replace /> : <>{children}</>;
}

/** Account pages of a stored account; the system administrator has none. */
export function StoredAccountRoute({ children }: { children: ReactNode }) {
  return usePanel() === "system" ? <Navigate to="/" replace /> : <>{children}</>;
}

/** Administrator pages; `only` keeps a page to one level. */
export function AdminRoute({ only, children }: { only?: AdminLevel; children: ReactNode }) {
  const panel = usePanel();
  if (panel === null) {
    return (
      <div className="space-y-4">
        <div>
          <p className="text-xs uppercase tracking-wider text-slate-400">Yönetim</p>
          <h1 className="text-2xl font-bold text-slate-100">Yönetici paneli</h1>
        </div>
        <EmptyState
          title="Bu sayfa yalnızca Yönetici rolüne açıktır."
          description={
            config.authMode !== "jwt"
              ? "Kullanıcı yönetimi JWT oturumu gerektirir."
              : "SOC Ekip Üyesi taleplerini ve rolleri yöneticiler yönetir."
          }
        />
      </div>
    );
  }
  return only && only !== panel ? <Navigate to="/" replace /> : <>{children}</>;
}

/** Pages every role has: a role change does not have to leave them. */
const SHARED_PAGES = /^\/(announcements|settings\/(account|mfa)|reports\/[^/]+)\/?$/;

/** When an open session moves between a panel and the user screens, leave the old role's page. */
export function useLeaveOldRolePage(): void {
  const { status } = useAuth();
  const panel = usePanel();
  const screens = status === "authenticated" ? (panel ?? "user") : null;
  const previous = useRef(screens);
  const navigate = useNavigate();
  const { pathname } = useLocation();

  useEffect(() => {
    const before = previous.current;
    previous.current = screens;
    if (before === null || screens === null || before === screens) return;
    if (!SHARED_PAGES.test(pathname)) navigate("/", { replace: true });
  }, [screens, pathname, navigate]);
}
