/** "API Key'lerim" · kullanım: key'i olan her provider'ın kotası, sayılarla ve çubukla. */
import { useEffect, useState } from "react";

import { REFRESHABLE } from "@/auth/usageApi";
import type { ProviderUsage, RefreshableProvider } from "@/auth/usageApi";
import type { ProviderUsageState, RefreshState } from "@/hooks/useProviderUsage";
import { periodLabel, renewalText, usageLevel, usageLevelLabel, usageNumbers } from "@/lib/usage";
import { formatDate } from "@/components/admin/adminShared";

import { LEVEL_TEXT, UsageBar } from "./UsageBar";

function isRefreshable(id: string): id is RefreshableProvider {
  return (REFRESHABLE as readonly string[]).includes(id);
}

const clock = (at: number | string): string =>
  new Date(at).toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" });

/** True until `at` (epoch ms); wakes up once, when it passes. */
function useUntil(at: number | null): boolean {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    setNow(Date.now());
    if (at === null || at <= Date.now()) return;
    const timer = setTimeout(() => setNow(Date.now()), Math.min(at - Date.now() + 50, 2_147_483_647));
    return () => clearTimeout(timer);
  }, [at]);
  return at !== null && at > now;
}

interface RowProps {
  usage: ProviderUsage;
  state: RefreshState | undefined;
  onRefresh: (provider: RefreshableProvider) => void;
}

function UsageRow({ usage: u, state, onRefresh }: RowProps) {
  const waiting = useUntil(state?.nextAt ?? null);
  const { provider } = u;
  const limited = u.limit !== null;
  return (
    <li data-testid={`usage-${provider}`} className="min-w-0 space-y-2 rounded-xl border border-surface-border bg-black/10 p-3">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <h3 lang="en" className="text-sm font-medium text-slate-100">{u.name}</h3>
        <span className={`text-xs font-semibold ${LEVEL_TEXT[usageLevel(u)]}`}>{usageLevelLabel(u)}</span>
      </div>
      <UsageBar usage={u} />
      <p className="text-sm tabular-nums text-slate-100">{usageNumbers(u)}</p>
      <p className="text-xs text-slate-300">
        {limited ? `Dönem: ${periodLabel(u)} · ${renewalText(u)}` : null}
        {u.period === "credits" ? `Bugün ${u.requests_today} sorgu` : null}
      </p>
      {u.source === "counted" ? (
        <p className="text-xs text-slate-400">Bu uygulamada sayıldı; key'in başka yerde yaptığı sorgular görünmez.</p>
      ) : u.measured_at ? (
        <p className="text-xs text-slate-400">
          Provider'dan okundu: {formatDate(u.measured_at)} {clock(u.measured_at)}
        </p>
      ) : null}
      {isRefreshable(provider) ? (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <button
            type="button"
            aria-label={`${u.name} kullanımını yenile`}
            // Not `disabled` while it runs: the keyboard focus stays here.
            aria-disabled={state?.busy || undefined}
            disabled={waiting}
            onClick={() => {
              if (!state?.busy) onRefresh(provider);
            }}
            className="min-h-9 rounded-lg border border-surface-border px-3 text-xs text-slate-200 transition hover:border-indigo-400/45 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {state?.busy ? "Yenileniyor…" : "Yenile"}
          </button>
          {waiting && state?.nextAt ? (
            <span className="text-xs text-slate-400">{clock(state.nextAt)} sonrasında yenilenebilir</span>
          ) : null}
        </div>
      ) : null}
      {state?.error ? <p role="status" className="text-xs text-yellow-200">{state.error}</p> : null}
    </li>
  );
}

export function UsagePanel({ state }: { state: ProviderUsageState }) {
  const rows = state.usage?.filter((u) => u.key_configured) ?? [];
  if (rows.length === 0 && !state.failed) return null;
  return (
    <section aria-labelledby="usage-heading" data-testid="usage-panel" className="glass space-y-3 p-4">
      <div>
        <h2 id="usage-heading" className="text-sm font-semibold text-slate-100">Kullanım</h2>
        <p className="mt-0.5 text-xs text-slate-400">Önbellekten gelen sonuç kota harcamaz.</p>
      </div>
      {state.failed ? (
        <div className="flex flex-wrap items-center gap-3 text-xs text-yellow-200">
          <p role="status">
            {rows.length ? "Kullanım güncellenemedi; son okunan sayılar gösteriliyor." : "Kullanım bilgisi şu an okunamıyor."}
          </p>
          <button type="button" onClick={state.reload} className="min-h-9 rounded-lg border border-surface-border px-3 text-slate-200">
            Yeniden dene
          </button>
        </div>
      ) : null}
      {rows.length ? (
        <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {rows.map((u) => (
            <UsageRow
              key={u.provider}
              usage={u}
              state={state.refreshes.get(u.provider)}
              onRefresh={(provider) => state.refresh(provider, false)}
            />
          ))}
        </ul>
      ) : null}
    </section>
  );
}
