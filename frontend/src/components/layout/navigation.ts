/**
 * Pages each kind of session may navigate to. The rail, the mobile bars and
 * the command palette all read this one list. Hiding a page is not access
 * control: the server enforces the role on every request.
 */
import { adminLevel, type AdminLevel } from "@/auth/adminLevel";
import { useAuth } from "@/auth/useAuth";
import type { IconName } from "@/components/common/Icon";

export interface NavItem {
  to: string;
  label: string;
  /** Label of the mobile bottom bar when it differs. */
  mobileLabel?: string;
  end: boolean;
  icon: IconName;
  /** Shows the number of unread announcements. */
  unread?: boolean;
}

export interface NavItems {
  main: readonly NavItem[];
  account: readonly NavItem[];
}

const ACCOUNT: NavItem = { to: "/settings/account", label: "Hesabım", end: false, icon: "user" };
/** İki aşamalı doğrulama (TOTP) kurulumu. */
const SECURITY: NavItem = { to: "/settings/mfa", label: "Güvenlik", end: false, icon: "shield" };
const ANNOUNCEMENTS: NavItem = { to: "/announcements", label: "Duyurular", end: false, icon: "announcement", unread: true };
const AUDIT: NavItem = { to: "/admin/audit", label: "Denetim kaydı", end: false, icon: "report" };

const USER_MAIN: readonly NavItem[] = [
  { to: "/", label: "Kontrol Paneli", mobileLabel: "Ana Sayfa", end: true, icon: "dashboard" },
  { to: "/analyze", label: "Analiz", end: true, icon: "search" },
  { to: "/analyze/batch", label: "Toplu", end: false, icon: "batch" },
  { to: "/providers", label: "Provider'lar", end: false, icon: "providers" },
  { to: "/cache", label: "Cache", end: false, icon: "cache" },
];
/** Oturum açmış her kullanıcının kendi provider API key'leri. */
export const API_KEYS_NAV_ITEM: NavItem = { to: "/settings/api-keys", label: "API Key'lerim", end: false, icon: "key" };
const USER_ACCOUNT: readonly NavItem[] = [
  ANNOUNCEMENTS, API_KEYS_NAV_ITEM, ACCOUNT, SECURITY,
];

const PANEL_NAV: Readonly<Record<AdminLevel, NavItems>> = {
  manager: {
    main: [
      { to: "/", label: "Genel bakış", end: true, icon: "dashboard" },
      { to: "/admin/users", label: "Kullanıcılar", end: false, icon: "users" },
      ANNOUNCEMENTS,
      AUDIT,
    ],
    account: [ACCOUNT, SECURITY],
  },
  system: {
    main: [
      { to: "/", label: "Sistem", end: true, icon: "providers" },
      { to: "/admin/managers", label: "Yöneticiler", end: false, icon: "manager" },
      { to: "/admin/accounts", label: "Hesaplar", end: false, icon: "users" },
      AUDIT,
    ],
    // The env-based system administrator has no stored account to manage.
    account: [ANNOUNCEMENTS, SECURITY],
  },
};

export const PANEL_TITLES: Readonly<Record<AdminLevel, string>> = {
  manager: "Kullanıcı Yönetimi",
  system: "Sistem Yönetimi",
};

/** The administrator panel this session uses; null for everyone else and while the session loads. */
export function usePanel(): AdminLevel | null {
  const { status, user } = useAuth();
  return status === "authenticated" ? adminLevel(user) : null;
}

/** Empty while the session loads, so no role's menu shows before the role is known. */
export function useNavItems(): NavItems {
  const { status, user } = useAuth();
  const panel = usePanel();
  if (status === "unknown") return { main: [], account: [] };
  if (panel) return PANEL_NAV[panel];
  return { main: USER_MAIN, account: status === "authenticated" && user ? USER_ACCOUNT : [] };
}
