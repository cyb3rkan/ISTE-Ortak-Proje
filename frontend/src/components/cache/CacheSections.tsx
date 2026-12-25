/**
 * Cache page sections (approved draft: story flow + capped refresh bars).
 */
import { useId, useState } from "react";

import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { formatBytes, formatNumber } from "@/lib/format";
import type { AnalysisLog, LogEntry } from "@/lib/analysisLog";
import type { CacheStatsDTO } from "@/types/api";

import { BAR_CAP, BIN_COUNT, formatAgo, formatRemaining, pendingRefreshes, refreshBins } from "./refreshWindow";
import type { Pending } from "./refreshWindow";

/** Glass card with a labelled header (a named region). */
function Section({ title, note, children, tone }: { title: string; note?: string; children: React.ReactNode; tone?: "danger" }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className={`glass ${tone === "danger" ? "border-red-400/35" : ""}`}>
      <header className="flex items-center gap-2 px-4 py-3">
        <h2 id={id} className={`text-sm font-semibold ${tone === "danger" ? "text-red-300" : "text-slate-100"}`}>{title}</h2>
        {note ? <span className="ml-auto text-xs text-slate-400">{note}</span> : null}
      </header>
      <div className="divider-fade" aria-hidden="true" />
      <div className="p-4">{children}</div>
    </section>
  );
}

function Tile({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div className="glass px-4 py-3.5">
      <p className="text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">{label}</p>
      <p className="mt-1.5 font-mono text-2xl font-bold text-grad-indigo">{value}</p>
      <p className="mt-0.5 text-[11.5px] text-slate-400">{sub}</p>
    </div>
  );
}

export function CacheTiles({ stats }: { stats: CacheStatsDTO }) {
  const avg = stats.entries > 0 && stats.size_bytes != null ? Math.round(stats.size_bytes / stats.entries) : null;
  return (
    <div data-testid="cache-tiles" className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      <Tile label="Kayıt" value={formatNumber(stats.entries)} sub="sunucu geneli · IOC gösterilmez" />
      <Tile label="Boyut" value={formatBytes(stats.size_bytes)} sub="disk üzerinde" />
      <Tile label="Saklama (TTL)" value={stats.ttl_hours != null ? `${stats.ttl_hours} saat` : "—"} sub="sonra taze sorgu" />
      <Tile label="Ortalama kayıt" value={formatBytes(avg)} sub="boyut ÷ kayıt" />
    </div>
  );
}

export function HowItWorks({ ttlHours }: { ttlHours: number | null }) {
  const ttl = ttlHours != null ? `${ttlHours} saat` : "TTL süresince";
  const step = "grid gap-0.5 rounded-xl border px-3 py-2.5";
  return (
    <Section title="Cache nasıl çalışır?">
      <ol className="flex flex-wrap items-center gap-2.5 text-sm">
        <li className={`${step} border-surface-border bg-white/[0.03]`}>
          <b className="text-[13px] text-slate-100">1 · Analiz isteği</b>
          <span className="text-xs text-slate-400">“Cache kullan” açık</span>
        </li>
        <li aria-hidden="true" className="text-slate-500">→</li>
        <li className={`${step} border-surface-border bg-white/[0.03]`}>
          <b className="text-[13px] text-slate-100">2 · Cache'te var mı?</b>
          <span className="text-xs text-slate-400">{ttlHours != null ? `Son ${ttlHours} saatte aynı IOC` : "Aynı IOC daha önce sorgulandı mı"}</span>
        </li>
        <li aria-hidden="true" className="text-slate-500">→</li>
        <li className="grid gap-2">
          <span className={`${step} border-cyan-400/40 bg-cyan-400/[0.06]`}>
            <b className="text-[13px] text-cyan-200">⚡ Evet · anında</b>
            <span className="text-xs text-slate-400">Provider sorgulanmaz, kota harcanmaz</span>
          </span>
          <span className={`${step} border-indigo-400/40 bg-indigo-500/[0.08]`}>
            <b className="text-[13px] text-indigo-100">● Hayır · canlı sorgu</b>
            <span className="text-xs text-slate-400">Sonuç {ttl} saklanır</span>
          </span>
        </li>
      </ol>
      <p className="mt-3 text-xs text-slate-400">
        Analizlerin kişisel cache'inde tutulur. Taze sonuç için analiz formunda “Cache kullan”ı kapat.
      </p>
    </Section>
  );
}

export function SessionCacheCard({ log }: { log: AnalysisLog }) {
  const { analyses, hits, saved } = log.counts;
  const pct = analyses > 0 ? Math.round((hits / analyses) * 100) : 0;
  return (
    <Section title="Bu sekmedeki analizlerin">
      {analyses === 0 ? (
        <p className="text-sm text-slate-400">
          Henüz analiz yok. Bu sekmede yaptığın analizler burada sayılır: kaçının cache'ten geldiği ve
          ne kadar provider sorgusu tasarruf edildiği.
        </p>
      ) : (
        <div className="flex items-center gap-5">
          <div
            role="img"
            aria-label={`Analizlerin yüzde ${pct}'i cache'ten geldi`}
            className="grid h-28 w-28 shrink-0 place-items-center rounded-full"
            style={{ background: `conic-gradient(#22d3ee 0 ${pct}%, rgb(255 255 255 / 0.08) ${pct}% 100%)` }}
          >
            <div className="grid h-[76%] w-[76%] place-content-center rounded-full bg-[#14142c] text-center">
              <b className="text-2xl text-slate-50">%{pct}</b>
              <span className="text-[11px] text-slate-400">cache'ten</span>
            </div>
          </div>
          <div className="min-w-0">
            <p className="text-[15px] text-slate-100">
              <b>{formatNumber(hits)} / {formatNumber(analyses)}</b> analiz cache'ten geldi
            </p>
            <p className="mt-1.5 text-xs text-slate-400">
              ≈ <b className="text-slate-100">{formatNumber(saved)} provider sorgusu</b> ve kotası tasarruf edildi.
            </p>
            <p className="mt-1 text-xs text-slate-400">Yalnızca bu sekmedeki analizlerden hesaplanır; sunucuya ek veri gitmez.</p>
          </div>
        </div>
      )}
    </Section>
  );
}

function hoursLabel(h: number): string {
  return h === 0 ? "şimdi" : `${Number.isInteger(h) ? h : h.toFixed(1)} sa`;
}

export function RefreshWindow({ entries, ttlHours, now }: { entries: readonly LogEntry[]; ttlHours: number | null; now: number }) {
  const title = `${ttlHours ?? 24} saatlik pencere — ne zaman yenilenecek?`;
  if (!ttlHours) {
    return (
      <Section title={title}>
        <p className="text-sm text-slate-400">Sunucu cache süresini bildirmedi; yenilenme zamanı hesaplanamıyor.</p>
      </Section>
    );
  }
  const pending = pendingRefreshes(entries, ttlHours, now);
  const bins = refreshBins(pending, ttlHours);
  const width = ttlHours / BIN_COUNT;
  const H = 120;
  return (
    <Section title={title} note={`${formatNumber(pending.length)} IOC · sütunun üzerine gel`}>
      {pending.length === 0 ? (
        <p className="text-sm text-slate-400">Bu sekmede cache'i süren bir analiz yok.</p>
      ) : null}
      <div
        role="img"
        aria-label={`Önümüzdeki ${ttlHours} saatte ${pending.length} IOC yenilenecek. Dilim başına: ${bins.join(", ")}`}
        className="grid h-[150px] items-end gap-1 border-b border-indigo-300/25"
        style={{ gridTemplateColumns: `repeat(${BIN_COUNT}, minmax(0, 1fr))` }}
      >
        {bins.map((n, i) => {
          const capped = n > BAR_CAP;
          const height = n ? Math.max(6, (Math.min(n, BAR_CAP) / BAR_CAP) * H) : 0;
          const from = hoursLabel(i * width);
          const to = hoursLabel((i + 1) * width);
          return (
            <div
              key={i}
              data-testid="refresh-bin"
              data-count={n}
              data-capped={capped}
              title={n ? `${from}–${to} içinde ${n} IOC yenilenecek` : `${from}–${to}: yok`}
              className="group flex h-full flex-col items-center justify-end"
            >
              {n ? (
                <span
                  className={`mb-0.5 font-mono text-[10px] ${capped ? "rounded bg-indigo-500/25 px-1 font-bold text-indigo-100" : "text-slate-300"}`}
                >
                  {n}
                </span>
              ) : null}
              <div
                className="relative w-full rounded-t-[5px] bg-[linear-gradient(180deg,#22d3ee,#818cf8_70%,#6366f1)] shadow-[0_0_12px_rgb(99_102_241/0.25)] transition group-hover:brightness-125"
                style={{ height }}
              >
                {capped ? (
                  <span aria-hidden="true" className="absolute -inset-x-0.5 top-4 h-[5px] -skew-y-12 bg-[#16163a]" />
                ) : null}
              </div>
            </div>
          );
        })}
      </div>
      <div className="mt-1.5 flex justify-between text-[11px] text-slate-400" aria-hidden="true">
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <span key={f}>{hoursLabel(f * ttlHours)}</span>
        ))}
      </div>
      <p className="mt-2 text-xs text-slate-400">
        {BAR_CAP} üstündeki sütunlar kesilir (⫽), gerçek sayı üstünde yazar — büyük bir toplu analiz küçük saatleri ezmez.
      </p>
    </Section>
  );
}

const SINGLES_SHOWN = 3;

function RemainingBar({ remaining, ttlHours }: { remaining: number; ttlHours: number }) {
  return (
    <span className="flex items-center gap-2 text-xs text-slate-400">
      <span className="h-1.5 w-24 overflow-hidden rounded-full bg-white/10" aria-hidden="true">
        <span className="block h-full rounded-full bg-[linear-gradient(90deg,#818cf8,#22d3ee)]" style={{ width: `${(remaining / ttlHours) * 100}%` }} />
      </span>
      {formatRemaining(remaining)}
    </span>
  );
}

function SourceChip({ fromCache }: { fromCache: boolean }) {
  return fromCache ? (
    <span className="rounded-full border border-cyan-400/35 bg-cyan-400/10 px-2 py-0.5 text-[11.5px] font-semibold text-cyan-200">⚡ Cache</span>
  ) : (
    <span className="rounded-full border border-indigo-400/30 bg-indigo-500/10 px-2 py-0.5 text-[11.5px] font-semibold text-indigo-200">● Canlı sorgu</span>
  );
}

export function RefreshList({ entries, ttlHours, now }: { entries: readonly LogEntry[]; ttlHours: number | null; now: number }) {
  const [showAll, setShowAll] = useState(false);
  const [openRun, setOpenRun] = useState<string | null>(null);
  if (!ttlHours) return null;
  const pending = pendingRefreshes(entries, ttlHours, now);
  if (pending.length === 0) return null;

  const singles = pending.filter((p) => !p.runId);
  const runs = new Map<string, Pending[]>();
  for (const p of pending) if (p.runId) runs.set(p.runId, [...(runs.get(p.runId) ?? []), p]);
  const shownSingles = showAll ? singles : singles.slice(0, SINGLES_SHOWN);
  const rows = [
    ...shownSingles.map((p) => ({ kind: "single" as const, remaining: p.remaining, single: p })),
    ...[...runs].map(([id, members]) => ({ kind: "run" as const, remaining: members[0].remaining, id, members })),
  ].sort((a, b) => a.remaining - b.remaining);
  const hidden = singles.length - shownSingles.length;

  return (
    <Section title="Yenilenme sırası" note="en yakından başlar">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[13px]">
          <thead>
            <tr className="text-[10.5px] uppercase tracking-wider text-slate-400">
              <th className="px-2 py-2 font-semibold">Analiz / IOC</th>
              <th className="px-2 py-2 font-semibold">Kaynak</th>
              <th className="px-2 py-2 font-semibold">Risk</th>
              <th className="px-2 py-2 font-semibold">Yenilenmeye kalan</th>
              <th className="px-2 py-2" />
            </tr>
          </thead>
          <tbody>
            {rows.map((row) =>
              row.kind === "single" ? (
                <tr key={row.single.ioc} data-testid="refresh-row" data-kind="single" className="border-t border-surface-border/60">
                  <td className="max-w-[22rem] truncate px-2 py-2 font-mono text-slate-100" title={row.single.ioc}>{row.single.ioc}</td>
                  <td className="px-2 py-2"><SourceChip fromCache={row.single.fromCache} /></td>
                  <td className="px-2 py-2"><RiskLevelBadge level={row.single.level} size="sm" /></td>
                  <td className="px-2 py-2"><RemainingBar remaining={row.remaining} ttlHours={ttlHours} /></td>
                  <td className="px-2 py-2" />
                </tr>
              ) : (
                <RunRows key={row.id} members={row.members} ttlHours={ttlHours} now={now} open={openRun === row.id} onToggle={() => setOpenRun(openRun === row.id ? null : row.id)} />
              ),
            )}
          </tbody>
        </table>
      </div>
      {hidden > 0 || showAll ? (
        <p className="mt-2 px-1 text-xs text-slate-400">
          Toplu analizler tek satır ·{" "}
          <button type="button" onClick={() => setShowAll(!showAll)} className="font-medium text-indigo-300 hover:underline">
            {showAll ? "Daha az göster" : `+${hidden} daha göster`}
          </button>
        </p>
      ) : null}
    </Section>
  );
}

function RunRows({ members, ttlHours, now, open, onToggle }: { members: Pending[]; ttlHours: number; now: number; open: boolean; onToggle: () => void }) {
  const at = members[0].runAt;
  return (
    <>
      <tr data-testid="refresh-row" data-kind="run" className="border-t border-surface-border/60">
        <td className="px-2 py-2 text-slate-100">
          <b>📦 Toplu analiz</b>
          {at ? <span className="text-slate-400"> · {formatAgo(at, now)}</span> : null}
        </td>
        <td className="px-2 py-2">
          <span className="rounded-full border border-indigo-400/30 bg-indigo-500/10 px-2 py-0.5 text-[11.5px] font-semibold text-indigo-200">
            {members.length} IOC
          </span>
        </td>
        <td className="px-2 py-2 text-slate-500">—</td>
        <td className="px-2 py-2"><RemainingBar remaining={members[0].remaining} ttlHours={ttlHours} /></td>
        <td className="px-2 py-2 text-right">
          <button
            type="button"
            aria-expanded={open}
            aria-label={`Toplu analizdeki ${members.length} IOC'yi ${open ? "gizle" : "göster"}`}
            onClick={onToggle}
            className="text-xs font-medium text-indigo-300 hover:underline"
          >
            {open ? "Gizle ▾" : "IOC'leri göster ▸"}
          </button>
        </td>
      </tr>
      {open ? (
        <tr>
          <td colSpan={5} className="px-2 pb-3">
            <ul className="grid max-h-56 gap-1 overflow-y-auto rounded-xl bg-white/[0.03] p-2 font-mono text-xs text-slate-300 sm:grid-cols-2 lg:grid-cols-3">
              {members.map((m) => (
                <li key={m.ioc} className="truncate" title={m.ioc}>{m.ioc}</li>
              ))}
            </ul>
          </td>
        </tr>
      ) : null}
    </>
  );
}
