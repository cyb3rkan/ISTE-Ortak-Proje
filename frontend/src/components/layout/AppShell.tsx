import type { ReactNode } from "react";
import { NavLink } from "react-router";

import { AnnouncementBanner, AnnouncementProvider, UnreadBadge } from "@/components/announcement/Announcement";
import { CommandPaletteProvider } from "@/components/command/CommandPalette";
import { useNavItems, usePanel } from "./navigation";
import { useLeaveOldRolePage } from "./RoleRoute";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

/**
 * Uygulama düzeni: sidebar + topbar + kaydırılabilir içerik alanı.
 * `data-panel` iki yönetici panelinin vurgu rengini seçer (globals.css).
 */
export function AppShell({ children }: { children: ReactNode }) {
  const panel = usePanel();
  const { main, account } = useNavItems();
  useLeaveOldRolePage();
  // Alt bar 5 ana sayfayla sınırlı (320px'te 44px dokunma alanı, tek satır);
  // hesap sayfaları mobilde alt barın üstündeki ayrı satırda durur.
  return (
    <div className="contents" data-panel={panel ?? undefined}>
    <CommandPaletteProvider>
    <AnnouncementProvider>
    <div className="flex h-full min-h-screen">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar />
        <AnnouncementBanner />
        {/* `relative`: <main> is the containing block of absolutely positioned
            descendants (e.g. `sr-only` text). Without it they were laid out
            against the document, escaped main's clipping and made the whole
            window scroll as well (shell sliding away, blank area below). */}
        <main className="relative flex-1 overflow-y-auto p-4 md:p-6">{children}</main>
        {account.length > 0 ? (
          <nav
            className="flex gap-1 overflow-x-auto border-t border-surface-border bg-[rgb(16_16_34/0.82)] px-2 backdrop-blur-md md:hidden"
            aria-label="Hesap bağlantıları"
          >
            {account.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `flex min-h-11 items-center whitespace-nowrap rounded-md px-1.5 text-[11px] min-[360px]:px-2.5 min-[360px]:text-xs ${
                    isActive ? "text-accent font-medium" : "text-slate-400"
                  }`
                }
              >
                {item.label}
                {item.unread ? <UnreadBadge className="ml-1" /> : null}
              </NavLink>
            ))}
          </nav>
        ) : null}
        {/* Kompakt mobil navigasyon — sidebar md altında gizlenir. */}
        {main.length > 0 ? (
          <nav
            className="flex border-t border-surface-border bg-[rgb(16_16_34/0.88)] pb-[env(safe-area-inset-bottom)] backdrop-blur-md md:hidden"
            aria-label="Ana navigasyon (mobil)"
          >
            {main.map((item) => (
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
                {item.mobileLabel ?? item.label}
                {item.unread ? <UnreadBadge className="ml-0.5" /> : null}
              </NavLink>
            ))}
          </nav>
        ) : null}
      </div>
    </div>
    </AnnouncementProvider>
    </CommandPaletteProvider>
    </div>
  );
}