/**
 * Role-aware part of the dashboard (under the search hero).
 *  - Everyday users: their recent checks, how strong their checks are (own
 *    verified keys) and a one-line guide to the risk levels.
 *  - SOC members: a summary of this tab (analyses, cache savings, key
 *    coverage), the high / critical results and the tab's risk mix.
 *  - Admins: the SOC part plus pending role requests (listed only for admins;
 *    the server enforces the role on /admin/users).
 *
 * Everything comes from the browser (tab-scoped analysis log, recent list)
 * or from the account's own key list; nothing here is a server-wide figure.
 */
import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { Link, useNavigate } from "react-router";

import { listAdminUsers } from "@/auth/adminUsersApi";
import { useAuth } from "@/auth/useAuth";
import { Panel } from "@/components/analyze/Panel";
import { RecentAnalysesCard } from "@/components/analyze/RecentAnalysesCard";
import { formatAgo } from "@/components/cache/refreshWindow";
import type { AnalyzeIntent } from "@/components/command/CommandPalette";
import { SkeletonBar } from "@/components/common/LoadingState";
import { ADMIN_NAV_ITEM } from "@/components/layout/Sidebar";
import { isAdminRole, resolveReportAudience } from "@/components/report/reportAudience";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { useProviderKeyStatus } from "@/hooks/useProviderKeyStatus";
import type { ProviderKeyGateState } from "@/hooks/useProviderKeyStatus";
import { readAnalysisLog } from "@/lib/analysisLog";
import type { LogEntry } from "@/lib/analysisLog";
import { keyCoverage, tabSummary } from "@/lib/dashboardStats";
import type { KeyCoverage, LevelKey, TabSummary } from "@/lib/dashboardStats";
import { normalizeRiskLevel } from "@/lib/format";
import { clearRecent, readRecent } from "@/lib/recentAnalyses";
import { riskLabel } from "@/lib/riskTone";

/** Age of a result's data; past a day it counts days, not hours. */
function age(at: number, now: number): string {
  const days = Math.floor((now - at) / 86_400_000);
  return days >= 1 ? `${days} gün önce` : formatAgo(at, now);
}

const ATTENTION_SHOWN = 6;
const LATEST_SHOWN = 4;
const API_KEYS_PATH = "/settings/api-keys";

function useOpenAnalysis(): (ioc: string) => void {
  const navigate = useNavigate();
  return (ioc: string) => {
    const intent: AnalyzeIntent = { ioc, autorun: true };
    navigate("/analyze", { state: { intent } });
  };
}

// ---------------------------------------------------------------------------
// Key coverage (shared by both views)
// ---------------------------------------------------------------------------

type CoverageView =
  | { kind: "loading" }
  | { kind: "ready"; coverage: KeyCoverage }
  | { kind: "note"; text: string };

function coverageView(state: ProviderKeyGateState): CoverageView {
  switch (state.kind) {
    case "checking":
      return { kind: "loading" };
    case "ready":
      return { kind: "ready", coverage: keyCoverage(state.verified.map((k) => k.provider)) };
    case "missing":
      return { kind: "ready", coverage: keyCoverage([]) };
    case "account-required":
      return { kind: "note", text: "Bu hesap provider key tutamaz." };
    case "unavailable":
      return { kind: "note", text: "Sunucuda key şifrelemesi kapalı." };
    case "not-applicable":
      return { kind: "note", text: "Bu modda key gerekmiyor." };
    default:
      return { kind: "note", text: "Key durumu şu an okunamadı." };
  }
}

function CoverageBar({ coverage }: { coverage: KeyCoverage }) {
  const pct = coverage.total > 0 ? (coverage.verified / coverage.total) * 100 : 0;
  return (
    <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-white/[0.06]" aria-hidden="true">
      <div
        className="h-full rounded-full bg-[linear-gradient(90deg,#818cf8,#22d3ee)] transition-[width] duration-500"
        style={{ width: `${pct}%` }}
      />
    </div>
  );
}

function CoverageNumber({ coverage }: { coverage: KeyCoverage }) {
  return (
    <p data-testid="key-coverage" className="flex items-baseline gap-1.5">
      <span className="font-mono text-[28px] font-semibold leading-none text-slate-50">
        {coverage.verified} <span className="text-base font-normal text-slate-500">/ {coverage.total}</span>
      </span>
    </p>
  );
}

// ---------------------------------------------------------------------------
// SOC: tab summary strip
// ---------------------------------------------------------------------------

function StatTile({ label, children, testId }: { label: string; children: ReactNode; testId?: string }) {
  return (
    <div className="glass flex min-w-0 flex-col p-4" data-testid={testId}>
      <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">{label}</p>
      <div className="mt-2 flex-1">{children}</div>
    </div>
  );
}

function KeyCoverageTile({ state }: { state: ProviderKeyGateState }) {
  const view = coverageView(state);
  return (
    <StatTile label="Provider key kapsamın">
      {view.kind === "loading" ? (
        <SkeletonBar className="h-7 w-20" />
      ) : view.kind === "note" ? (
        <p className="text-sm text-slate-400">{view.text}</p>
      ) : (
        <>
          <CoverageNumber coverage={view.coverage} />
          <CoverageBar coverage={view.coverage} />
          <p className="mt-2 text-xs text-slate-400">
            Skor en fazla <b className="font-semibold text-slate-200">{view.coverage.maxScore}/100</b> olabilir
            {view.coverage.next ? (
              <>
                {" · "}
                <Link to={API_KEYS_PATH} className="font-medium text-indigo-300 hover:text-indigo-200 hover:underline">
                  Kapsamı artır →
                </Link>
              </>
            ) : null}
          </p>
        </>
      )}
    </StatTile>
  );
}

function TabStrip({ summary, keyState }: { summary: TabSummary; keyState: ProviderKeyGateState }) {
  return (
    <section aria-label="Bu sekmenin özeti" className="grid grid-cols-1 gap-4 md:grid-cols-3">
      <KeyCoverageTile state={keyState} />
      <StatTile label="Bu sekmede analiz" testId="tab-analyses">
        <p className="font-mono text-[28px] font-semibold leading-none text-slate-50">{summary.analyses}</p>
        <p className={`mt-3 text-xs ${summary.attention > 0 ? "font-medium text-red-300" : "text-slate-400"}`}>
          {summary.attention > 0 ? `${summary.attention} yüksek / kritik` : "Yüksek riskli sonuç yok"}
          {summary.indicators > 0 ? <span className="font-normal text-slate-500"> · {summary.indicators} farklı IOC</span> : null}
        </p>
      </StatTile>
      <StatTile label="Cache'ten gelen" testId="tab-cache">
        <p className="font-mono text-[28px] font-semibold leading-none text-slate-50">
          {summary.hitRate === null ? "—" : `%${summary.hitRate}`}
        </p>
        <p className="mt-3 text-xs text-slate-400">
          {summary.hitRate === null
            ? "Henüz analiz yok"
            : summary.saved > 0
              ? `${summary.saved} provider sorgusu tasarruf edildi`
              : "Henüz tasarruf yok"}
        </p>
      </StatTile>
    </section>
  );
}

// ---------------------------------------------------------------------------
// SOC: attention list and risk mix
// ---------------------------------------------------------------------------

function AttentionSection({ entries, now }: { entries: readonly LogEntry[]; now: number }) {
  const open = useOpenAnalysis();
  const items = entries
    .filter((e) => ["HIGH", "CRITICAL"].includes(normalizeRiskLevel(e.level)))
    .sort((a, b) => b.writtenAt - a.writtenAt);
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
                <RiskLevelBadge level={e.level} size="sm" label={riskLabel(e.level)} />
                <span className="hidden w-20 shrink-0 whitespace-nowrap text-right text-[11.5px] text-slate-500 sm:block">{age(e.writtenAt, now)}</span>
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

/** Fixed order and status colours; every segment also has a labelled count. */
const MIX: ReadonlyArray<{ key: LevelKey; label: string; swatch: string }> = [
  { key: "CRITICAL", label: "Kritik", swatch: "bg-red-400" },
  { key: "HIGH", label: "Yüksek", swatch: "bg-orange-400" },
  { key: "MEDIUM", label: "Orta", swatch: "bg-yellow-400" },
  { key: "LOW", label: "Düşük", swatch: "bg-green-400" },
  { key: "UNKNOWN", label: "Bilinmiyor", swatch: "bg-slate-500" },
];

function mixLabel(summary: TabSummary): string {
  const parts = MIX.filter((m) => m.key !== "UNKNOWN" || summary.byLevel.UNKNOWN > 0).map(
    (m) => `${summary.byLevel[m.key]} ${m.label.toLocaleLowerCase("tr")}`,
  );
  return `Risk dağılımı: ${parts.join(", ")}`;
}

function RiskMixSection({ summary, entries, now }: { summary: TabSummary; entries: readonly LogEntry[]; now: number }) {
  const open = useOpenAnalysis();
  const total = summary.indicators;
  const latest = [...entries].sort((a, b) => b.writtenAt - a.writtenAt).slice(0, LATEST_SHOWN);
  const segments = MIX.filter((m) => summary.byLevel[m.key] > 0);
  return (
    <Panel title="Risk dağılımı" icon="dashboard" note={total > 0 ? `bu sekme · ${total} IOC` : "bu sekme"}>
      {total === 0 ? (
        <p className="text-sm text-slate-400">Henüz analiz yok. Bu sekmede analiz ettiğin IOC'lerin risk seviyeleri burada özetlenir.</p>
      ) : (
        <>
          <div role="img" aria-label={mixLabel(summary)} className="flex h-3 gap-0.5">
            {segments.map((m) => (
              <div
                key={m.key}
                title={`${m.label}: ${summary.byLevel[m.key]}`}
                className={`${m.swatch} h-full first:rounded-l-[4px] last:rounded-r-[4px]`}
                style={{ width: `${(summary.byLevel[m.key] / total) * 100}%` }}
              />
            ))}
          </div>
          <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-slate-300" aria-hidden="true">
            {MIX.filter((m) => m.key !== "UNKNOWN" || summary.byLevel.UNKNOWN > 0).map((m) => (
              <li key={m.key} className="flex items-center gap-1.5">
                <span className={`h-2.5 w-2.5 rounded-[3px] ${m.swatch}`} />
                {m.label} <span className="font-mono text-slate-100">{summary.byLevel[m.key]}</span>
              </li>
            ))}
          </ul>
          <div className="divider-fade my-3" aria-hidden="true" />
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Son analizler</h3>
          <ul className="-mx-1 mt-1.5 space-y-0.5">
            {latest.map((e) => (
              <li key={e.ioc}>
                <button
                  type="button"
                  aria-label={`Yeniden analiz et: ${e.ioc}`}
                  onClick={() => open(e.ioc)}
                  className="flex w-full min-w-0 items-center gap-2 rounded-lg px-2 py-1.5 text-left transition hover:bg-white/[0.04]"
                >
                  <span className="min-w-0 flex-1 truncate font-mono text-[12.5px] text-slate-200" title={e.ioc}>{e.ioc}</span>
                  <RiskLevelBadge level={e.level} size="sm" label={riskLabel(e.level)} />
                  <span className="w-20 shrink-0 whitespace-nowrap text-right text-[11px] text-slate-500">{age(e.writtenAt, now)}</span>
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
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
  const waiting = typeof pending === "number" && pending > 0;
  return (
    <section
      aria-label="Yönetim"
      className={`glass flex flex-wrap items-center gap-3 px-4 py-3 ${waiting ? "ring-1 ring-yellow-400/30" : ""}`}
    >
      <p data-testid="pending-role-requests" className="flex-1 text-sm text-slate-200">
        {pending === null
          ? "Rol talepleri yükleniyor…"
          : pending === "error"
            ? "Kullanıcı listesi şu an okunamadı."
            : waiting
              ? <><b className="font-mono text-lg text-yellow-300">{pending}</b> rol talebi onay bekliyor</>
              : "Bekleyen rol talebi yok."}
      </p>
      <Link to={ADMIN_NAV_ITEM.to} className="text-sm font-medium text-indigo-300 hover:text-indigo-200 hover:underline">
        {ADMIN_NAV_ITEM.label} ›
      </Link>
    </section>
  );
}

function SocSections({ owner, admin }: { owner: string; admin: boolean }) {
  const keyStatus = useProviderKeyStatus();
  const [now] = useState(() => Date.now());
  const [log] = useState(() => readAnalysisLog(owner));
  const summary = useMemo(() => tabSummary(log), [log]);
  return (
    <div className="space-y-4">
      <TabStrip summary={summary} keyState={keyStatus.state} />
      {admin ? <AdminSection /> : null}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <AttentionSection entries={log.entries} now={now} />
        <RiskMixSection summary={summary} entries={log.entries} now={now} />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Everyday
// ---------------------------------------------------------------------------

function KeyPowerCard({ state }: { state: ProviderKeyGateState }) {
  const view = coverageView(state);
  return (
    <Panel title="Kontrol gücün" icon="key">
      {view.kind === "loading" ? (
        <SkeletonBar className="h-7 w-24" />
      ) : view.kind === "note" ? (
        <p className="text-sm text-slate-400">{view.text}</p>
      ) : (
        <div className="flex h-full flex-col">
          <div className="flex items-baseline gap-2">
            <CoverageNumber coverage={view.coverage} />
            <span className="text-sm text-slate-400">kaynak bağlı</span>
          </div>
          <CoverageBar coverage={view.coverage} />
          <p className="mt-3 text-sm leading-relaxed text-slate-300">
            Sonuçların en fazla <b className="font-semibold text-slate-100">{view.coverage.maxScore}/100</b> puana
            kadar hesaplanabiliyor. Ne kadar çok kaynak, o kadar güvenilir sonuç.
          </p>
          {view.coverage.next ? (
            <p className="mt-2 text-sm text-slate-400">
              En çok fark yaratacak: <b className="font-semibold text-slate-100">{view.coverage.next.name}</b>{" "}
              <span className="text-slate-500">(+{view.coverage.next.weight} puan)</span>
            </p>
          ) : (
            <p className="mt-2 text-sm text-green-300">Bütün kaynaklar bağlı.</p>
          )}
          <Link
            to={API_KEYS_PATH}
            className="mt-4 inline-flex w-fit items-center gap-1 rounded-lg bg-white/[0.04] px-3 py-1.5 text-sm font-medium text-slate-100 ring-1 ring-white/10 transition hover:bg-white/[0.08]"
          >
            {view.coverage.next ? "Key ekle →" : "Key'lerimi yönet →"}
          </Link>
        </div>
      )}
    </Panel>
  );
}

const GUIDE: ReadonlyArray<{ level: string; label: string; action: string }> = [
  { level: "CRITICAL", label: "Kritik", action: "açma, engelle" },
  { level: "HIGH", label: "Yüksek", action: "açmadan önce sor" },
  { level: "MEDIUM", label: "Orta", action: "dikkatli ol" },
  { level: "LOW", label: "Düşük", action: "belirgin tehdit yok" },
  { level: "UNKNOWN", label: "Bilinmiyor", action: "yeterli bilgi yok, güvenli sayma" },
];

function ReadingGuide() {
  return (
    <section aria-label="Sonuç nasıl okunur?" className="glass flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-3 text-sm">
      <h2 className="font-semibold text-slate-100">Sonuç nasıl okunur?</h2>
      {GUIDE.map((g) => (
        <span key={g.level} className="flex items-center gap-2 text-slate-400">
          <RiskLevelBadge level={g.level} size="sm" label={g.label} />
          {g.action}
        </span>
      ))}
    </section>
  );
}

function EverydaySections({ owner }: { owner: string }) {
  const open = useOpenAnalysis();
  const keyStatus = useProviderKeyStatus();
  const [recent, setRecent] = useState(() => readRecent(owner));
  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
        <RecentAnalysesCard
          items={recent}
          onOpen={open}
          onClear={() => {
            clearRecent(owner);
            setRecent([]);
          }}
          disabled={false}
        />
        <KeyPowerCard state={keyStatus.state} />
      </div>
      <ReadingGuide />
    </div>
  );
}

export function RoleSections() {
  const { user } = useAuth();
  if (!user) return null;
  const owner = user.username;
  if (resolveReportAudience(user.role) === "everyday") {
    return <EverydaySections owner={owner} />;
  }
  return <SocSections owner={owner} admin={isAdminRole(user.role)} />;
}
