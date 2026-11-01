import type { ReactNode } from "react";
import { NavLink } from "react-router";

import { useAuth } from "@/auth/useAuth";
import { ACCOUNT_NAV_ITEM, ADMIN_NAV_ITEM, API_KEYS_NAV_ITEM, MFA_NAV_ITEM, Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

const MOBILE_NAV = [
  { to: "/", label: "Ana Sayfa", end: true },
  { to: "/analyze", label: "Analiz", end: true },
  { to: "/analyze/batch", label: "Toplu", end: false },
  { to: "/providers", label: "Provider'lar", end: false },
  { to: "/cache", label: "Cache", end: false },
];

/** Uygulama düzeni: sidebar + topbar + kaydırılabilir içerik alanı. */
export function AppShell({ children }: { children: ReactNode }) {
  const { status, user } = useAuth();
  const signedIn = status === "authenticated" && !!user;
  // Alt bar 5 ana sayfayla sınırlı (320px'te 44px dokunma alanı, tek satır);
  // hesap sayfaları mobilde alt barın üstündeki ayrı satırda durur.
  const accountItems = [
    ...(signedIn ? [API_KEYS_NAV_ITEM, ACCOUNT_NAV_ITEM, MFA_NAV_ITEM] : []),
    ...(signedIn && user?.role === "admin" ? [ADMIN_NAV_ITEM] : []),
  ];
  return (
    <div className="flex h-full min-h-screen bg-surface">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar />
        <main className="flex-1 overflow-y-auto p-4 md:p-6">{children}</main>
        {accountItems.length > 0 ? (
          <nav
            className="flex gap-1 overflow-x-auto border-t border-surface-border bg-surface-raised px-2 md:hidden"
            aria-label="Hesap bağlantıları"
          >
            {accountItems.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `flex min-h-11 items-center whitespace-nowrap rounded-md px-3 text-xs ${
                    isActive ? "text-accent font-medium" : "text-slate-400"
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>
        ) : null}
        {/* Kompakt mobil navigasyon — sidebar md altında gizlenir. */}
        <nav
          className="flex border-t border-surface-border bg-surface-raised pb-[env(safe-area-inset-bottom)] md:hidden"
          aria-label="Ana navigasyon (mobil)"
        >
          {MOBILE_NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `flex min-h-11 min-w-0 flex-1 items-center justify-center whitespace-nowrap px-0.5 text-center text-[11px] min-[360px]:text-xs ${
                  isActive ? "text-accent font-medium" : "text-slate-400"
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
      </div>
    </div>
  );
}