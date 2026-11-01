import { NavLink } from "react-router";

import { useAuth } from "@/auth/useAuth";

/** Yalnızca Yönetici oturumunda gösterilir (yetkiyi backend zorlar). */
export const ADMIN_NAV_ITEM = { to: "/admin/users", label: "Kullanıcılar", end: false };
/** Oturum açmış her kullanıcının kendi provider API key'leri. */
export const API_KEYS_NAV_ITEM = { to: "/settings/api-keys", label: "API Key'lerim", end: false };
export const ACCOUNT_NAV_ITEM = { to: "/settings/account", label: "Hesabım", end: false };
/** İki aşamalı doğrulama (TOTP) kurulumu. */
export const MFA_NAV_ITEM = { to: "/settings/mfa", label: "Güvenlik", end: false };

const NAV_ITEMS = [
  { to: "/", label: "Kontrol Paneli", end: true },
  { to: "/analyze", label: "Analiz", end: true },
  { to: "/analyze/batch", label: "Toplu", end: false },
  { to: "/providers", label: "Provider'lar", end: false },
  { to: "/cache", label: "Cache", end: false },
];

export function Sidebar() {
  const { status, user } = useAuth();
  const signedIn = status === "authenticated" && !!user;
  const items = [
    ...NAV_ITEMS,
    ...(signedIn ? [API_KEYS_NAV_ITEM, ACCOUNT_NAV_ITEM, MFA_NAV_ITEM] : []),
    ...(signedIn && user?.role === "admin" ? [ADMIN_NAV_ITEM] : []),
  ];
  return (
    <aside className="hidden w-56 shrink-0 border-r border-surface-border bg-surface-raised md:block">
      <div className="flex h-14 items-center gap-2 border-b border-surface-border px-4">
        <span className="text-accent text-lg font-bold">◆</span>
        <span className="font-semibold tracking-tight">IOC Enricher</span>
      </div>
      <nav className="flex flex-col gap-1 p-3" aria-label="Primary">
        {items.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            className={({ isActive }) =>
              `rounded-md px-3 py-2 text-sm transition-colors ${
                isActive
                  ? "bg-accent/10 text-accent font-medium"
                  : "text-slate-400 hover:bg-slate-700/30 hover:text-slate-200"
              }`
            }
          >
            {item.label}
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}