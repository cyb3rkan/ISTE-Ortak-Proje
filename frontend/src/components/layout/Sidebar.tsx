import { NavLink } from "react-router";

import { useAuth } from "@/auth/useAuth";
import { Icon } from "@/components/common/Icon";
import type { IconName } from "@/components/common/Icon";

export interface NavItem {
  to: string;
  label: string;
  end: boolean;
  icon: IconName;
}

/** Yalnızca Yönetici oturumunda gösterilir (yetkiyi backend zorlar). */
export const ADMIN_NAV_ITEM: NavItem = { to: "/admin/users", label: "Kullanıcılar", end: false, icon: "users" };
/** Oturum açmış her kullanıcının kendi provider API key'leri. */
export const API_KEYS_NAV_ITEM: NavItem = { to: "/settings/api-keys", label: "API Key'lerim", end: false, icon: "key" };
export const ACCOUNT_NAV_ITEM: NavItem = { to: "/settings/account", label: "Hesabım", end: false, icon: "user" };
/** İki aşamalı doğrulama (TOTP) kurulumu. */
export const MFA_NAV_ITEM: NavItem = { to: "/settings/mfa", label: "Güvenlik", end: false, icon: "shield" };

export const MAIN_NAV_ITEMS: readonly NavItem[] = [
  { to: "/", label: "Kontrol Paneli", end: true, icon: "dashboard" },
  { to: "/analyze", label: "Analiz", end: true, icon: "search" },
  { to: "/analyze/batch", label: "Toplu", end: false, icon: "batch" },
  { to: "/providers", label: "Provider'lar", end: false, icon: "providers" },
  { to: "/cache", label: "Cache", end: false, icon: "cache" },
];

/** The pages this session may navigate to (rail and command palette). */
export function useNavItems(): { main: readonly NavItem[]; account: NavItem[] } {
  const { status, user } = useAuth();
  const signedIn = status === "authenticated" && !!user;
  return {
    main: MAIN_NAV_ITEMS,
    account: [
      ...(signedIn ? [API_KEYS_NAV_ITEM, ACCOUNT_NAV_ITEM, MFA_NAV_ITEM] : []),
      ...(signedIn && user?.role === "admin" ? [ADMIN_NAV_ITEM] : []),
    ],
  };
}

function RailLink({ item }: { item: NavItem }) {
  return (
    <NavLink to={item.to} end={item.end} className="rail-item">
      <Icon name={item.icon} />
      <span className="rail-label">{item.label}</span>
    </NavLink>
  );
}

/**
 * Desktop navigation: a 60px icon rail that widens over the content on hover
 * or keyboard focus (styles: `.hover-rail` in globals.css). Below `md` the
 * mobile bars in AppShell are used instead.
 */
export function Sidebar() {
  const { main, account } = useNavItems();
  return (
    <aside className="relative hidden w-[60px] shrink-0 md:block">
      <nav className="hover-rail" aria-label="Primary" data-rail="collapsible">
        <div className="rail-brand">
          <span className="rail-logo" aria-hidden="true" />
          <span className="rail-label font-semibold tracking-tight text-slate-100">IOC Enricher</span>
        </div>
        {main.map((item) => (
          <RailLink key={item.to} item={item} />
        ))}
        {account.length > 0 ? <div className="rail-sep divider-fade" aria-hidden="true" /> : null}
        {account.map((item) => (
          <RailLink key={item.to} item={item} />
        ))}
      </nav>
    </aside>
  );
}
