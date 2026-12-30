import { useNavigate } from "react-router";

import { sessionRoleLabel } from "@/auth/adminLevel";
import { roleLabel } from "@/auth/roleLabels";
import { useAuth } from "@/auth/useAuth";
import { useHealth } from "@/hooks/useHealth";
import { Icon } from "@/components/common/Icon";
import { useCommandPalette } from "@/components/command/CommandPalette";
import { config } from "@/lib/config";
import { PANEL_TITLES, usePanel } from "./navigation";
import { StatusBadge } from "./StatusBadge";

/** Canlı backend sağlık göstergesi ve (jwt modunda) Auth kontrolleri içeren üst bar. */
export function Topbar() {
  const { data, error, loading } = useHealth();
  const { status, user, logout } = useAuth();
  const navigate = useNavigate();
  const palette = useCommandPalette();
  const panel = usePanel();
  // Until the role is known nothing role-specific is shown.
  const known = status !== "unknown";
  const roleTone = panel ? "panel-role" : "bg-slate-700/50 text-slate-200";

  let badge: React.ReactNode;
  if (loading) {
    badge = <StatusBadge tone="neutral" label="Backend kontrol ediliyor…" shortLabel="Kontrol…" />;
  } else if (error) {
    badge = (
      <StatusBadge
        tone="error"
        label="Backend erişilemiyor"
        shortLabel="Erişilemiyor"
        title={error}
      />
    );
  } else if (data) {
    badge = (
      <StatusBadge
        tone="ok"
        label={`Backend çevrimiçi · v${data.version}`}
        shortLabel="Çevrimiçi"
        title={`${data.providers_configured} provider yapılandırıldı`}
      />
    );
  } else {
    badge = <StatusBadge tone="neutral" label="Bilinmiyor" />;
  }

  async function handleLogout() {
    await logout();
    navigate("/login", { replace: true });
  }

  const showAuthControls =
    config.authMode === "jwt" && status === "authenticated";

  return (
    <>
    <header className="relative flex h-14 items-center justify-between gap-2 bg-[rgb(16_16_40/0.35)] px-3 backdrop-blur-md sm:px-4">
      <div className={`flex items-center gap-2 whitespace-nowrap md:hidden ${panel ? "min-w-0" : "shrink-0"}`}>
        <span className="rail-logo" aria-hidden="true" />
        <span className={panel ? "truncate text-sm font-semibold" : "font-semibold"}>
          {panel ? PANEL_TITLES[panel] : "IOC Enricher"}
        </span>
      </div>
      <div className="hidden min-w-0 items-center gap-4 md:flex">
        {known ? (
          <>
            <h1 className={panel ? "text-sm font-semibold text-(--accent-soft)" : "text-sm font-medium text-slate-300"}>
              {panel ? PANEL_TITLES[panel] : "Threat Intelligence Konsolu"}
            </h1>
            <button
              type="button"
              onClick={palette.open}
              aria-label="Ara (Ctrl K)"
              className="gradient-border flex w-72 items-center gap-2 rounded-xl bg-[rgb(40_40_84/0.35)] px-3 py-1.5 text-sm text-slate-400 transition hover:text-slate-200"
            >
              <Icon name="search" className="h-4 w-4" />
              <span className="flex-1 text-left">{panel ? "Sayfaya git…" : "IOC ara veya sayfaya git…"}</span>
              <span className="kbd">Ctrl K</span>
            </button>
          </>
        ) : null}
      </div>
      <div className={`flex items-center gap-2 sm:gap-3 ${panel ? "shrink-0" : "min-w-0"}`}>
        {known ? (
          <button
            type="button"
            onClick={palette.open}
            aria-label="Ara (Ctrl K)"
            // Below 400px the bar has no room for it (no horizontal overflow); the
            // pages are one tap away in the bottom navigation.
            className="hidden h-9 w-9 items-center justify-center rounded-lg text-slate-300 hover:bg-white/5 min-[400px]:flex md:hidden"
          >
            <Icon name="search" className="h-4 w-4" />
          </button>
        ) : null}
        {badge}
        {showAuthControls ? (
          <div className="flex items-center gap-2">
            {user ? (
              <span
                className="hidden text-xs text-slate-400 sm:inline"
                data-testid="session-account"
                title={`Oturum açık hesap: ${user.username} — rol: ${sessionRoleLabel(user)}`}
              >
                {user.username}
                <span
                  data-testid="session-role"
                  className={`ml-1 rounded-sm px-1.5 py-0.5 ${roleTone}`}
                >
                  {sessionRoleLabel(user)}
                </span>
                {user.role_request ? (
                  <span
                    data-testid="session-role-request"
                    className="ml-1 rounded-sm bg-amber-500/10 px-1.5 py-0.5 text-amber-300"
                    title="Talebiniz bir yöneticinin onayını bekliyor; onaylanana kadar mevcut rolünüzle devam edersiniz."
                  >
                    {roleLabel(user.role_request)} talebi bekliyor
                  </span>
                ) : null}
              </span>
            ) : null}
            <button
              type="button"
              onClick={handleLogout}
              className="flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-200 ring-1 ring-white/10 transition hover:bg-white/10"
            >
              <Icon name="logout" className="hidden h-3.5 w-3.5 sm:block" />
              Çıkış Yap
            </button>
          </div>
        ) : null}
      </div>
      <div className="divider-fade absolute inset-x-0 bottom-0" aria-hidden="true" />
    </header>
    {showAuthControls && user ? (
      // Dar ekranlarda üst bar satırı rol etiketine yer bırakmaz; rol yine de
      // açıkça görünsün diye ayrı, sarabilen bir satırda gösterilir (yalnızca < sm).
      <p
        className="border-b border-surface-border bg-[rgb(16_16_40/0.35)] px-3 py-1 text-xs text-slate-400 sm:hidden"
        data-testid="session-account-mobile"
      >
        <span className="break-all">{user.username}</span>
        <span className="mx-1" aria-hidden>
          ·
        </span>
        Rol:{" "}
        <span
          data-testid="session-role-mobile"
          className={`rounded-sm px-1.5 py-0.5 ${roleTone}`}
        >
          {sessionRoleLabel(user)}
        </span>
        {user.role_request ? (
          <span className="ml-1 text-amber-300" data-testid="session-role-request-mobile">
            · {roleLabel(user.role_request)} talebi bekliyor
          </span>
        ) : null}
      </p>
    ) : null}
    </>
  );
}