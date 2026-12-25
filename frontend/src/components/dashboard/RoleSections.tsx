/**
 * Role-aware part of the dashboard (under the shared search hero and tiles).
 *  - Everyday users: their recent analyses (open again → Analiz, key gate applies).
 *  - SOC members: this tab's high / critical results.
 *  - Admins: the SOC part plus pending role requests (listed only for admins;
 *    the server enforces the role on /admin/users).
 */
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router";

import { listAdminUsers } from "@/auth/adminUsersApi";
import { useAuth } from "@/auth/useAuth";
import { Panel } from "@/components/analyze/Panel";
import { RecentAnalysesCard } from "@/components/analyze/RecentAnalysesCard";
import { formatAgo } from "@/components/cache/refreshWindow";
import type { AnalyzeIntent } from "@/components/command/CommandPalette";
import { ADMIN_NAV_ITEM } from "@/components/layout/Sidebar";
import { isAdminRole, resolveReportAudience } from "@/components/report/reportAudience";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { readAnalysisLog } from "@/lib/analysisLog";
import { normalizeRiskLevel } from "@/lib/format";
import { clearRecent, readRecent } from "@/lib/recentAnalyses";

const ATTENTION_SHOWN = 6;

function useOpenAnalysis(): (ioc: string) => void {
  const navigate = useNavigate();
  return (ioc: string) => {
    const intent: AnalyzeIntent = { ioc, autorun: true };
    navigate("/analyze", { state: { intent } });
  };
}

function EverydaySection({ owner }: { owner: string }) {
  const open = useOpenAnalysis();
  const [recent, setRecent] = useState(() => readRecent(owner));
  return (
    <RecentAnalysesCard
      items={recent}
      onOpen={open}
      onClear={() => {
        clearRecent(owner);
        setRecent([]);
      }}
      disabled={false}
    />
  );
}

function AttentionSection({ owner }: { owner: string }) {
  const open = useOpenAnalysis();
  const [now] = useState(() => Date.now());
  const [items] = useState(() =>
    readAnalysisLog(owner)
      .entries.filter((e) => ["HIGH", "CRITICAL"].includes(normalizeRiskLevel(e.level)))
      .sort((a, b) => b.writtenAt - a.writtenAt),
  );
  const shown = items.slice(0, ATTENTION_SHOWN);
  return (
    <Panel title="Dikkat gerektirenler" icon="shield" note="bu sekmedeki yüksek / kritik sonuçlar">
      {shown.length === 0 ? (
        <p className="text-sm text-slate-400">Bu sekmede yüksek riskli sonuç yok. Analiz ettiğin kritik ve yüksek IOC'ler burada listelenir.</p>
      ) : (
        <ul className="-mx-1 space-y-0.5">
          {shown.map((e) => (
            <li key={e.ioc} data-testid="attention-row" data-ioc={e.ioc}>
              <button
                type="button"
                aria-label={`Yeniden analiz et: ${e.ioc}`}
                onClick={() => open(e.ioc)}
                className="flex w-full min-w-0 items-center gap-2.5 rounded-lg px-2 py-2 text-left transition hover:bg-[linear-gradient(90deg,rgb(99_102_241/0.16),transparent)]"
              >
                <span className="min-w-0 flex-1 truncate font-mono text-[13px] text-slate-100" title={e.ioc}>{e.ioc}</span>
                <RiskLevelBadge level={e.level} size="sm" />
                <span className="hidden w-20 shrink-0 text-right text-[11.5px] text-slate-500 sm:block">{formatAgo(e.writtenAt, now)}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {items.length > ATTENTION_SHOWN ? (
        <p className="mt-2 px-1 text-xs text-slate-400">+{items.length - ATTENTION_SHOWN} sonuç daha · tamamı Cache sayfasındaki yenilenme sırasında</p>
      ) : null}
    </Panel>
  );
}

function AdminSection() {
  const [pending, setPending] = useState<number | null | "error">(null);
  useEffect(() => {
    const controller = new AbortController();
    listAdminUsers(controller.signal)
      .then((users) => {
        if (!controller.signal.aborted) setPending(users.filter((u) => u.requested_role).length);
      })
      .catch(() => {
        if (!controller.signal.aborted) setPending("error");
      });
    return () => controller.abort();
  }, []);
  return (
    <Panel title="Yönetim" icon="users">
      <p data-testid="pending-role-requests" className="text-sm text-slate-200">
        {pending === null
          ? "Rol talepleri yükleniyor…"
          : pending === "error"
            ? "Kullanıcı listesi şu an okunamadı."
            : pending > 0
              ? <><b className="text-2xl text-yellow-300">{pending}</b> rol talebi onay bekliyor</>
              : "Bekleyen rol talebi yok."}
      </p>
      <Link to={ADMIN_NAV_ITEM.to} className="mt-3 inline-block text-sm font-medium text-indigo-300 hover:underline">
        {ADMIN_NAV_ITEM.label} ›
      </Link>
    </Panel>
  );
}

export function RoleSections() {
  const { user } = useAuth();
  if (!user) return null;
  const owner = user.username;
  if (resolveReportAudience(user.role) === "everyday") {
    return <EverydaySection owner={owner} />;
  }
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
      <AttentionSection owner={owner} />
      {isAdminRole(user.role) ? <AdminSection /> : null}
    </div>
  );
}
