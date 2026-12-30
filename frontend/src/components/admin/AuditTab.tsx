/**
 * Denetim kaydı. Filtreler (işlem türü, hesap, yerel gün aralığı)
 * ve sayfa adreste tutulur ve sunucuya gönderilir; filtre değişince ilk
 * sayfaya dönülür. Ters aralıkta istek gönderilmez. Kayıtlar yerel güne göre
 * gruplanır; güvenlik olayları renk + simge + metinle işaretlenir. Sistem
 * Yöneticisi aynı filtrelerle CSV indirebilir. Yönetici yalnızca kendi
 * görebildiği kayıtların süzgeçlerini görür; asıl süzme sunucudadır.
 */
import { useEffect, useMemo, useState } from "react";

import type { AdminLevel } from "@/auth/adminLevel";
import { describeAdminError, exportAudit } from "@/auth/adminUsersApi";
import type { AdminUser, AuditEntry, AuditFilterQuery, AuditQuery } from "@/auth/authTypes";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { useMediaQuery } from "@/hooks/useMediaQuery";
import type { ParamsUpdater } from "@/hooks/useUrlParams";
import {
  DEFAULT_AUDIT_FILTERS,
  auditActionLabel,
  auditFiltersFromParams,
  auditFiltersToParams,
  auditGroups,
  auditTargetLabel,
  browserTimeZone,
  dayHeading,
  groupActions,
  isSecurityAction,
  localDayKey,
  localDayRangeToUtc,
  localTime,
  todayKey,
  type AuditFilters,
  type AuditGroupKey,
} from "@/lib/adminAudit";

import { downloadBlob, safeFilename } from "@/lib/download";
import { formatNumber } from "@/lib/format";

import { AuditDetail, BTN, SecurityMark } from "./adminShared";
import { useAuditPage } from "./useAuditPage";

export const AUDIT_PAGE_SIZE = 20;

interface Props {
  users: readonly AdminUser[];
  params: URLSearchParams;
  setParams: ParamsUpdater;
  /** The system administrator also gets the CSV export and the system actions. */
  level: AdminLevel;
}

interface DayGroup {
  key: string;
  heading: string;
  entries: AuditEntry[];
}

function groupByDay(entries: readonly AuditEntry[], timeZone: string): DayGroup[] {
  const today = todayKey(timeZone);
  const groups: DayGroup[] = [];
  for (const e of entries) {
    const key = localDayKey(e.at, timeZone) ?? "?";
    let g = groups.at(-1);
    if (!g || g.key !== key) {
      g = { key, heading: key === "?" ? "Tarihi okunamayan" : dayHeading(key, today), entries: [] };
      groups.push(g);
    }
    g.entries.push(e);
  }
  return groups;
}

const INPUT = "min-h-9 rounded-lg border border-surface-border bg-surface px-2 text-sm text-slate-200";

type ExportState = { kind: "idle" | "busy" } | { kind: "done" | "failed"; text: string };

function ExportButton({ filters, empty }: { filters: AuditFilterQuery | null; empty: boolean }) {
  const [state, setState] = useState<ExportState>({ kind: "idle" });
  // The result belongs to the filters it was made with.
  const key = JSON.stringify(filters);
  useEffect(() => setState({ kind: "idle" }), [key]);

  async function download() {
    if (!filters) return;
    setState({ kind: "busy" });
    try {
      const { blob, truncated, total } = await exportAudit(filters);
      downloadBlob(safeFilename(`denetim-kaydi-${todayKey()}`, "csv"), blob);
      const matching = total === null ? "" : ` (filtrelere uyan toplam ${formatNumber(total)} kayıt)`;
      setState({
        kind: "done",
        text: truncated
          ? `Dosyada yalnızca en yeni kayıtlar var${matching}. Eskiler için tarih aralığını daraltın.`
          : "CSV dosyası indirildi.",
      });
    } catch (err) {
      setState({ kind: "failed", text: describeAdminError(err) });
    }
  }

  return (
    <div className="flex max-w-md flex-col gap-1.5 sm:items-end">
      <button type="button" disabled={!filters || empty || state.kind === "busy"} onClick={() => void download()} className={BTN}>
        {state.kind === "busy" ? "Hazırlanıyor…" : "CSV indir"}
      </button>
      {state.kind === "done" ? <p role="status" className="text-xs text-emerald-300 sm:text-right">{state.text}</p> : null}
      {state.kind === "failed" ? <p role="alert" className="text-xs text-red-300 sm:text-right">{state.text}</p> : null}
    </div>
  );
}

export function AuditTab({ users, params, setParams, level }: Props) {
  const isDesktop = useMediaQuery("(min-width: 1024px)");
  const filters = auditFiltersFromParams(params);
  const timeZone = browserTimeZone();
  const range = localDayRangeToUtc(filters.from, filters.to, timeZone);
  const actions = groupActions(filters.group, level);

  const filterQuery: AuditFilterQuery | null = range
    ? {
        ...(actions ? { actions } : {}),
        ...(filters.account !== null ? { accountId: filters.account } : {}),
        ...range,
      }
    : null;
  const query: AuditQuery | null = filterQuery
    ? { limit: AUDIT_PAGE_SIZE, offset: (filters.page - 1) * AUDIT_PAGE_SIZE, ...filterQuery }
    : null;
  // Keyed on the serialized query: the same filters do not refetch.
  const { state, reload } = useAuditPage(query);

  const accounts = useMemo(
    () =>
      users
        .filter((u) => level === "system" || u.role !== "admin")
        .sort((a, b) => a.username.localeCompare(b.username, "tr")),
    [users, level],
  );
  const chosenAccount = users.find((u) => u.id === filters.account);
  const filtered =
    filters.group !== "all" || filters.account !== null || filters.from !== "" || filters.to !== "";

  // Read the current URL inside the updater: quick successive changes must
  // not overwrite each other with this render's (stale) filters.
  function update(change: Partial<AuditFilters>, replace = false) {
    setParams((p) => auditFiltersToParams(p, { ...auditFiltersFromParams(p), page: 1, ...change }), { replace });
  }

  function goToPage(page: number) {
    setParams((p) => auditFiltersToParams(p, { ...auditFiltersFromParams(p), page }));
  }

  const groups = state.kind === "ready" ? groupByDay(state.page.entries, timeZone) : [];

  return (
    <section aria-labelledby="audit-heading" data-testid="audit-log" className="glass space-y-4 rounded-2xl p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="audit-heading" className="font-semibold text-slate-100">Denetim kaydı</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {level === "system"
              ? "Her yönetici işlemi ve güvenlik olayı."
              : "Normal ve SOC hesaplarındaki işlemler, güvenlik olayları ve duyurular."}{" "}
            Panelden silinemez; en yenisi üstte. Saatler bu cihazın saat diliminde gösterilir.
          </p>
        </div>
        {level === "system" ? (
          <ExportButton filters={filterQuery} empty={state.kind === "ready" && state.page.total === 0} />
        ) : null}
      </div>

      <div className="space-y-3">
        <div role="group" aria-label="İşlem türü" className="flex flex-wrap gap-1.5">
          {([{ key: "all", label: "Tümü" }, ...auditGroups(level)] as ReadonlyArray<{ key: AuditGroupKey; label: string }>).map((g) => (
            <button
              key={g.key}
              type="button"
              aria-pressed={filters.group === g.key}
              onClick={() => update({ group: g.key })}
              className={`min-h-9 rounded-full border px-3 text-xs transition ${
                filters.group === g.key
                  ? "border-accent bg-accent/15 text-slate-100"
                  : "border-surface-border text-slate-400 hover:text-slate-200"
              }`}
            >
              {g.label}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1 text-xs text-slate-400">
            Hesap
            <select
              value={filters.account === null ? "" : String(filters.account)}
              onChange={(e) => update({ account: e.target.value ? Number(e.target.value) : null })}
              className={`${INPUT} min-w-44`}
            >
              <option value="">Tüm hesaplar</option>
              {accounts.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username}
                </option>
              ))}
              {filters.account !== null && !accounts.some((u) => u.id === filters.account) ? (
                <option value={filters.account}>{chosenAccount?.username ?? `Silinmiş hesap #${filters.account}`}</option>
              ) : null}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-400">
            Başlangıç
            <input type="date" value={filters.from} max={filters.to || undefined} onChange={(e) => update({ from: e.target.value }, true)} className={INPUT} />
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-400">
            Bitiş
            <input type="date" value={filters.to} min={filters.from || undefined} onChange={(e) => update({ to: e.target.value }, true)} className={INPUT} />
          </label>
          {filtered ? (
            <button type="button" onClick={() => setParams((p) => auditFiltersToParams(p, DEFAULT_AUDIT_FILTERS))} className={BTN}>
              Filtreleri temizle
            </button>
          ) : null}
        </div>
      </div>

      {!range ? (
        <p role="alert" className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-sm text-amber-200">
          Başlangıç tarihi bitiş tarihinden sonra olamaz.
        </p>
      ) : state.kind === "loading" || state.kind === "idle" ? (
        <LoadingState label="Denetim kaydı yükleniyor…" />
      ) : state.kind === "error" ? (
        <ErrorState message={state.message} onRetry={reload} />
      ) : state.page.entries.length === 0 ? (
        <EmptyState
          title={filtered ? "Bu filtrelere uyan kayıt yok." : "Henüz kayıt yok."}
          description={filtered ? "Filtreleri değiştirin ya da temizleyin." : undefined}
        />
      ) : (
        <>
          {isDesktop ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-surface-border text-[11px] uppercase tracking-wider text-slate-400">
                    <th scope="col" className="w-20 px-2.5 py-2 font-semibold">Saat</th>
                    <th scope="col" className="px-2.5 py-2 font-semibold">İşlem</th>
                    <th scope="col" className="px-2.5 py-2 font-semibold">Yapan</th>
                    <th scope="col" className="px-2.5 py-2 font-semibold">Hedef</th>
                    <th scope="col" className="px-2.5 py-2 font-semibold">Ayrıntı</th>
                  </tr>
                </thead>
                {groups.map((g) => (
                  <tbody key={g.key}>
                    <tr>
                      <th scope="rowgroup" colSpan={5} className="px-2.5 pb-1.5 pt-4 text-left text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        <span data-testid="audit-day">{g.heading}</span>
                      </th>
                    </tr>
                    {g.entries.map((e) => {
                      const security = isSecurityAction(e.action);
                      return (
                        <tr
                          key={e.id}
                          data-testid="audit-entry"
                          className={`border-b border-surface-border ${security ? "bg-orange-400/5 shadow-[inset_3px_0_0_#fb923c]" : ""}`}
                        >
                          <td className="whitespace-nowrap px-2.5 py-2.5 tabular-nums text-slate-300">
                            <time dateTime={e.at}>{localTime(e.at, timeZone)}</time>
                          </td>
                          <td className="px-2.5 py-2.5">
                            <span className="flex flex-wrap items-center gap-2 text-slate-100">
                              {auditActionLabel(e.action)}
                              {security ? <SecurityMark /> : null}
                            </span>
                          </td>
                          <td className="wrap-anywhere px-2.5 py-2.5 text-slate-300">{e.actor}</td>
                          <td className="wrap-anywhere px-2.5 py-2.5 text-slate-300">{auditTargetLabel(e)}</td>
                          <td className="px-2.5 py-2.5 text-xs text-slate-300"><AuditDetail action={e.action} detail={e.detail} /></td>
                        </tr>
                      );
                    })}
                  </tbody>
                ))}
              </table>
            </div>
          ) : (
            <div className="space-y-3">
              {groups.map((g) => (
                <div key={g.key}>
                  <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    <span data-testid="audit-day">{g.heading}</span>
                  </h3>
                  <ul className="space-y-2">
                    {g.entries.map((e) => {
                      const security = isSecurityAction(e.action);
                      return (
                        <li
                          key={e.id}
                          data-testid="audit-entry"
                          className={`rounded-xl border border-surface-border bg-surface-raised p-3 text-sm ${
                            security ? "border-l-[3px] border-l-orange-400" : ""
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="font-medium text-slate-100">{auditActionLabel(e.action)}</span>
                            <time dateTime={e.at} className="text-xs tabular-nums text-slate-400">{localTime(e.at, timeZone)}</time>
                          </div>
                          {security ? <div className="mt-1"><SecurityMark /></div> : null}
                          <p className="mt-1 wrap-anywhere text-xs text-slate-400">
                            {e.actor}
                            {e.target_id !== null ? ` → ${auditTargetLabel(e)}` : ""}
                          </p>
                          {e.detail?.trim() ? <p className="mt-0.5 text-xs text-slate-300"><AuditDetail action={e.action} detail={e.detail} /></p> : null}
                        </li>
                      );
                    })}
                  </ul>
                </div>
              ))}
            </div>
          )}
          <div className="flex items-center justify-end gap-2 text-sm text-slate-400">
            <span className="tabular-nums">
              {`${state.page.offset + 1}–${Math.min(state.page.offset + state.page.limit, state.page.total)} / ${state.page.total}`}
            </span>
            <button type="button" disabled={filters.page <= 1} onClick={() => goToPage(filters.page - 1)} className={BTN}>
              Önceki
            </button>
            <button
              type="button"
              disabled={state.page.offset + AUDIT_PAGE_SIZE >= state.page.total}
              onClick={() => goToPage(filters.page + 1)}
              className={BTN}
            >
              Sonraki
            </button>
          </div>
        </>
      )}
    </section>
  );
}
