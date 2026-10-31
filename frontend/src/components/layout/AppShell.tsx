import type { ReactNode } from "react";
import { NavLink } from "react-router";

import { useAuth } from "@/auth/useAuth";
import { ADMIN_NAV_ITEM, API_KEYS_NAV_ITEM, Sidebar } from "./Sidebar";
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
  const mobileItems = [
    ...MOBILE_NAV,
    ...(signedIn ? [{ ...API_KEYS_NAV_ITEM, label: "Key'ler" }] : []),
    ...(signedIn && user?.role === "admin" ? [{ ...ADMIN_NAV_ITEM, label: "Kullanıcı" }] : []),
  ];
  return (
    <div className="flex h-full min-h-screen bg-surface">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar />
        <main className="flex-1 overflow-y-auto p-4 md:p-6">{children}</main>
        {/* Kompakt mobil navigasyon — sidebar md altında gizlenir. */}
        <nav
          className="flex border-t border-surface-border bg-surface-raised pb-[env(safe-area-inset-bottom)] md:hidden"
          aria-label="Ana navigasyon (mobil)"
        >
          {mobileItems.map((item) => (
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