import { NavLink } from "react-router";

import { UnreadBadge } from "@/components/announcement/Announcement";
import { Icon } from "@/components/common/Icon";

import { useNavItems, type NavItem } from "./navigation";

function RailLink({ item }: { item: NavItem }) {
  return (
    <NavLink to={item.to} end={item.end} className="rail-item">
      <Icon name={item.icon} />
      <span className="rail-label">{item.label}</span>
      {/* On the icon, so it also shows while the rail is narrow. */}
      {item.unread ? <UnreadBadge className="absolute left-5 top-0.5" /> : null}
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
