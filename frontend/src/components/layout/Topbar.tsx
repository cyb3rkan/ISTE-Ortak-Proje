import { useNavigate } from "react-router";

import { roleLabel } from "@/auth/roleLabels";
import { useAuth } from "@/auth/useAuth";
import { useHealth } from "@/hooks/useHealth";
import { config } from "@/lib/config";
import { StatusBadge } from "./StatusBadge";

/** Canlı backend sağlık göstergesi ve (jwt modunda) Auth kontrolleri içeren üst bar. */
export function Topbar() {
  const { data, error, loading } = useHealth();
  const { status, user, logout } = useAuth();
  const navigate = useNavigate();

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
    <header className="flex h-14 items-center justify-between gap-2 border-b border-surface-border bg-surface-raised px-3 sm:px-4">
      <div className="flex shrink-0 items-center gap-2 whitespace-nowrap md:hidden">
        <span className="text-accent text-lg font-bold">◆</span>
        <span className="font-semibold">IOC Enricher</span>
      </div>
      <h1 className="hidden text-sm font-medium text-slate-400 md:block">
        Threat Intelligence Konsolu
      </h1>
      <div className="flex min-w-0 items-center gap-2 sm:gap-3">
        {badge}
        {showAuthControls ? (
          <div className="flex items-center gap-2">
            {user ? (
              <span
                className="hidden text-xs text-slate-400 sm:inline"
                data-testid="session-account"
                title={`Oturum açık hesap: ${user.username} — rol: ${roleLabel(user.role)}`}
              >
                {user.username}
                <span
                  data-testid="session-role"
                  className="ml-1 rounded-sm bg-slate-700/50 px-1.5 py-0.5 text-slate-200"
                >
                  {roleLabel(user.role)}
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
              className="whitespace-nowrap rounded-md border border-surface-border bg-surface px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-accent/50"
            >
              Çıkış Yap
            </button>
          </div>
        ) : null}
      </div>
    </header>
    {showAuthControls && user ? (
      // Dar ekranlarda üst bar satırı rol etiketine yer bırakmaz; rol yine de
      // açıkça görünsün diye ayrı, sarabilen bir satırda gösterilir (yalnızca < sm).
      <p
        className="border-b border-surface-border bg-surface-raised px-3 py-1 text-xs text-slate-400 sm:hidden"
        data-testid="session-account-mobile"
      >
        <span className="break-all">{user.username}</span>
        <span className="mx-1" aria-hidden>
          ·
        </span>
        Rol:{" "}
        <span
          data-testid="session-role-mobile"
          className="rounded-sm bg-slate-700/50 px-1.5 py-0.5 text-slate-200"
        >
          {roleLabel(user.role)}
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