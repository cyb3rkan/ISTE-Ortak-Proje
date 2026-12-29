/**
 * Yönetici paneli — `/admin/users`.
 *
 *  - Yalnızca `admin` rolündeki oturum için istek gönderilir; diğer roller
 *    bilgi mesajı görür. Asıl yetki kontrolü backend'dedir (bkz.
 *    docs/tr/security/accounts-api-contract.md) — burada gizlenen bir düğme
 *    güvenlik sınırı değildir.
 *  - Sekmeler: Genel bakış, Kullanıcılar, Denetim kaydı, Duyuru ve yalnızca
 *    Sistem Yöneticisine Sistem (auth/adminLevel.ts). Sekme, filtreler, sayfa ve açık hesap adreste tutulur (`?tab=users&status=pending&user=7`).
 *  - Yönetici MFA'sı zorunluysa ve oturum MFA'dan geçmediyse backend
 *    `mfa-required` döner; sayfa kurulum sayfasına yönlendiren bir uyarı gösterir.
 *
 * Sekmeler: components/admin/{OverviewTab,UsersTab,AuditTab,AnnouncementTab,SystemTab}.tsx.
 */
import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";

import { isSystemAdmin, sessionRoleLabel } from "@/auth/adminLevel";
import { describeAdminError, listAdminUsers } from "@/auth/adminUsersApi";
import type { AdminUser } from "@/auth/authTypes";
import { isMfaRequired } from "@/auth/mfaApi";
import { useAuth } from "@/auth/useAuth";
import { AnnouncementTab } from "@/components/admin/AnnouncementTab";
import { AuditTab } from "@/components/admin/AuditTab";
import { OverviewTab } from "@/components/admin/OverviewTab";
import { SystemTab } from "@/components/admin/SystemTab";
import { UsersTab } from "@/components/admin/UsersTab";
import { MfaRequiredNotice } from "@/components/admin/adminShared";
import type { StatusFilter } from "@/components/admin/userFilters";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { config } from "@/lib/config";
import { useUrlParams } from "@/hooks/useUrlParams";

type ListState =
  | { kind: "loading" }
  | { kind: "mfa-required" }
  | { kind: "error"; message: string }
  | { kind: "ready"; users: AdminUser[] };

type TabKey = "overview" | "users" | "audit" | "announcement" | "system";

const TABS: ReadonlyArray<{ key: TabKey; label: string }> = [
  { key: "overview", label: "Genel bakış" },
  { key: "users", label: "Kullanıcılar" },
  { key: "audit", label: "Denetim kaydı" },
  { key: "announcement", label: "Duyuru" },
];
const SYSTEM_TABS: typeof TABS = [...TABS, { key: "system", label: "Sistem" }];

function tabFrom(params: URLSearchParams, tabs: typeof TABS): TabKey {
  const t = params.get("tab");
  return tabs.find((x) => x.key === t)?.key ?? "overview";
}

function Header({ level }: { level: string | null }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div>
        <p className="text-xs uppercase tracking-wider text-slate-400">Yönetim</p>
        <h1 className="text-2xl font-bold text-slate-100">Yönetici paneli</h1>
      </div>
      {level !== null ? (
        <span data-testid="admin-level" className="rounded-full border border-surface-border bg-surface-raised px-3 py-1 text-xs text-slate-300">
          {level}
        </span>
      ) : null}
    </div>
  );
}

export function AdminUsersPage() {
  const { status, user } = useAuth();
  const [params, setParams] = useUrlParams();
  const [state, setState] = useState<ListState>({ kind: "loading" });
  const [notice, setNotice] = useState<string | null>(null);
  const tabRefs = useRef<Partial<Record<TabKey, HTMLButtonElement | null>>>({});
  const system = isSystemAdmin(user);
  const tabs = system ? SYSTEM_TABS : TABS;
  const tab = tabFrom(params, tabs);

  const isAdmin = config.authMode === "jwt" && status === "authenticated" && user?.role === "admin";

  // The System tab is not offered at this level: leave the address too.
  const wrongTab = isAdmin && !system && params.get("tab") === "system";
  useEffect(() => {
    if (!wrongTab) return;
    setParams(
      (p) => {
        p.delete("tab");
        return p;
      },
      { replace: true },
    );
  }, [wrongTab, setParams]);

  const load = useCallback(async (signal?: AbortSignal) => {
    setState({ kind: "loading" });
    try {
      const users = await listAdminUsers(signal);
      if (!signal?.aborted) setState({ kind: "ready", users });
    } catch (err) {
      if (signal?.aborted) return;
      setState(isMfaRequired(err) ? { kind: "mfa-required" } : { kind: "error", message: describeAdminError(err) });
    }
  }, []);

  useEffect(() => {
    if (!isAdmin) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [isAdmin, load]);

  // On a phone the tab row scrolls sideways: keep the selected tab in sight.
  const ready = state.kind === "ready";
  useEffect(() => {
    if (ready) tabRefs.current[tab]?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }, [ready, tab]);

  const handleUpdated = useCallback((updated: AdminUser, message?: string) => {
    setState((prev) =>
      prev.kind === "ready" ? { kind: "ready", users: prev.users.map((u) => (u.id === updated.id ? updated : u)) } : prev,
    );
    setNotice(message ?? null);
  }, []);

  const handleDeleted = useCallback(
    (deleted: AdminUser) => {
      setState((prev) => (prev.kind === "ready" ? { kind: "ready", users: prev.users.filter((u) => u.id !== deleted.id) } : prev));
      setParams((p) => {
        const next = new URLSearchParams(p);
        next.delete("user");
        return next;
      });
      setNotice(`${deleted.username}: hesap silindi.`);
    },
    [setParams],
  );

  function selectTab(key: TabKey, extra: Record<string, string> = {}) {
    setParams(() => new URLSearchParams(key === "overview" ? extra : { tab: key, ...extra }));
  }

  function onTabKey(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const delta = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!delta) return;
    event.preventDefault();
    const next = tabs[(index + delta + tabs.length) % tabs.length].key;
    selectTab(next);
    tabRefs.current[next]?.focus();
  }

  if (!isAdmin || !user) {
    return (
      <div className="space-y-4">
        <Header level={null} />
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

  const users = state.kind === "ready" ? state.users : [];
  const pending = users.filter((u) => u.requested_role).length;

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <Header level={sessionRoleLabel(user)} />

      <p aria-live="polite" className={notice ? "text-sm text-emerald-300" : "sr-only"} data-testid="admin-users-notice">
        {notice ?? ""}
      </p>

      {state.kind === "loading" ? <LoadingState label="Hesaplar yükleniyor…" /> : null}
      {state.kind === "mfa-required" ? <MfaRequiredNotice /> : null}
      {state.kind === "error" ? <ErrorState message={state.message} onRetry={() => void load()} /> : null}

      {state.kind === "ready" ? (
        <>
          <div role="tablist" aria-label="Yönetici paneli" className="flex gap-1 overflow-x-auto border-b border-surface-border">
            {tabs.map((t, i) => (
              <button
                key={t.key}
                ref={(el) => {
                  tabRefs.current[t.key] = el;
                }}
                type="button"
                role="tab"
                id={`admin-tab-${t.key}`}
                aria-selected={tab === t.key}
                aria-controls={`admin-panel-${t.key}`}
                tabIndex={tab === t.key ? 0 : -1}
                onClick={() => selectTab(t.key)}
                onKeyDown={(e) => onTabKey(e, i)}
                className={`-mb-px flex min-h-11 shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 px-2.5 text-sm transition sm:gap-2 sm:px-3.5 ${
                  tab === t.key ? "border-accent text-slate-100" : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
              >
                {t.label}
                {t.key === "users" && pending > 0 ? (
                  <span className="rounded-full bg-amber-400/15 px-2 text-[11px] font-semibold text-amber-200">
                    {pending}
                    <span className="sr-only sm:not-sr-only"> talep</span>
                  </span>
                ) : null}
              </button>
            ))}
          </div>

          <div role="tabpanel" id={`admin-panel-${tab}`} aria-labelledby={`admin-tab-${tab}`}>
            {tab === "overview" ? (
              <OverviewTab
                users={users}
                actor={user}
                onUpdated={handleUpdated}
                onShowUsers={(s: StatusFilter) => selectTab("users", s === "all" ? {} : { status: s })}
                onShowAudit={() => selectTab("audit")}
              />
            ) : tab === "users" ? (
              <UsersTab
                users={users}
                actor={user}
                params={params}
                setParams={setParams}
                onUpdated={handleUpdated}
                onDeleted={handleDeleted}
                onShowAudit={(id) => selectTab("audit", { account: String(id) })}
              />
            ) : tab === "announcement" ? (
              <AnnouncementTab />
            ) : tab === "system" ? (
              <SystemTab username={user.username} />
            ) : (
              <AuditTab users={users} params={params} setParams={setParams} canExport={system} />
            )}
          </div>
        </>
      ) : null}
    </div>
  );
}
