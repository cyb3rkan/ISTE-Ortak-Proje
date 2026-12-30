import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";

import { Card } from "@/components/common/Card";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { batchFileBase, batchToCsv, batchToJson } from "@/lib/batchExport";
import { MAX_BUSY_IN_A_ROW, rowCompletion } from "@/lib/completion";
import type { RowCompletionView } from "@/lib/completion";
import { downloadTextFile, safeFilename } from "@/lib/download";
import { toStixBundle } from "@/lib/stix";
import { revealInvisible, toDisplayString } from "@/lib/safeRender";
import type { BatchEnrichResponse, BatchErrorItem, EnrichmentDTO } from "@/types/api";
import { needsHumanReview, verdictLevel } from "@/lib/verdict";

type RiskFilter = "all" | "critical" | "high" | "medium" | "low" | "missing" | "failed";
type SortKey = "ioc" | "score" | "level";
type SortDir = "asc" | "desc";

interface BatchResultsTableProps {
  results: EnrichmentDTO[];
  /** Row selection is dropped when this changes (default: `results`); a comment added to a row keeps it. */
  selectionKey?: unknown;
  errors: Array<BatchErrorItem & Record<string, unknown>>;
  /** Satırdaki "Detay" düğmesi; verilmezse sütun gösterilmez. */
  onSelect?: (result: EnrichmentDTO) => void;
  /** Detayı açık olan sonucun IOC'si (satır ve düğme işaretlenir). */
  selectedIoc?: string | null;
  /** Re-run the given failed IOCs; the button is shown only when given. */
  onRetry?: (iocs: string[]) => void;
  retrying?: boolean;
  /** Offer the full JSON download (analyst view). CSV is always offered. */
  allowJson?: boolean;
  /** Response summary, included in the JSON download. */
  summary?: BatchEnrichResponse["summary"];
  /** IOC → busy answers in a row: "sırada bekliyor" (another request is looking it up). */
  queued?: ReadonlyMap<string, number>;
  /** Manual retry of an IOC that stayed busy MAX_BUSY_IN_A_ROW times in a row. */
  onRetryQueued?: (ioc: string) => void;
}

interface ActionStatus {
  tone: "ok" | "error";
  text: string;
}

const actionClass =
  "rounded-md border border-surface-border bg-white/[0.03] px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-indigo-400/45 hover:text-slate-100 disabled:cursor-not-allowed disabled:opacity-50";

const FILTERS: Array<{ key: RiskFilter; label: string }> = [
  { key: "all", label: "Tümü" },
  { key: "critical", label: "Kritik" },
  { key: "high", label: "Yüksek" },
  { key: "medium", label: "Orta" },
  { key: "low", label: "Düşük" },
  { key: "missing", label: "Eksik" },
  { key: "failed", label: "Başarısız" },
];

// Backend error codes -> Turkish labels. Unknown codes are shown verbatim so
// new error types are never hidden.
const ERROR_TYPE_LABELS: Record<string, string> = {
  validation_error: "Doğrulama hatası",
  execution_error: "İşlem hatası",
  deadline_exceeded: "Süre aşımı",
  quota_exceeded: "IOC kotası doldu",
  busy: "Başka bir istekte sorgulanıyor",
  unknown_error: "Beklenmeyen hata",
};

function errorTypeLabel(code: string): string {
  return ERROR_TYPE_LABELS[code] ?? code;
}

function humanReviewFlag(result: EnrichmentDTO): boolean {
  return needsHumanReview(result);
}

type MissingView = Exclude<RowCompletionView, { kind: "complete" }>;

/**
 * VirusTotal missing: the row's main label — neutral while it waits, amber
 * when it could not be completed. Never the green of a settled low risk.
 */
function CompletionPill({ view }: { view: MissingView }) {
  const pending = view.state === "pending";
  return (
    <span
      data-completion="primary"
      title={view.detail}
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-2 py-0.5 text-xs font-semibold ${
        pending ? "border-indigo-400/40 bg-indigo-500/10 text-indigo-200" : "border-amber-400/45 bg-amber-500/10 text-amber-200"
      }`}
    >
      <span
        aria-hidden="true"
        className={`h-1.5 w-1.5 rounded-full ${pending ? "bg-indigo-300 motion-safe:animate-pulse" : "bg-amber-300"}`}
      />
      {/* Narrow screens show the short text; screen readers always get the full one. */}
      <span aria-hidden="true" className="sm:hidden">
        {view.shortLabel}
      </span>
      <span className="sr-only sm:not-sr-only">{view.label}</span>
    </span>
  );
}

/**
 * busy: another request is looking the IOC up. Not a failure — "sırada
 * bekliyor"; after MAX_BUSY_IN_A_ROW in a row the loop leaves it to the user.
 */
function QueuedNote({ ioc, count, onRetry }: { ioc: string; count: number; onRetry?: (ioc: string) => void }) {
  const stuck = count >= MAX_BUSY_IN_A_ROW;
  return (
    <span data-completion="queued" className="inline-flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
      <span className="sm:whitespace-nowrap" title="Aynı IOC başka bir istekte (ör. başka bir sekmede) sorgulanıyor.">
        {stuck ? `${count} kez üst üste sırada kaldı` : "sırada bekliyor"}
      </span>
      {stuck && onRetry ? (
        <button
          type="button"
          onClick={() => onRetry(ioc)}
          aria-label={`${ioc} için yeniden dene`}
          className="rounded-md border border-indigo-400/45 bg-indigo-500/[0.12] px-2 py-0.5 text-[11px] font-medium text-indigo-100 hover:bg-indigo-500/25"
        >
          Yeniden dene
        </button>
      ) : null}
    </span>
  );
}

/** Only an extra source is missing: a small note, the row keeps its level. */
function MinorNotes({ view }: { view: MissingView }) {
  return (
    <>
      {view.notes.map((note) => (
        <span key={note} data-completion="minor" title={view.detail} className="text-[11px] text-slate-400">
          {note}
        </span>
      ))}
    </>
  );
}

export function BatchResultsTable({
  results,
  selectionKey = results,
  errors,
  onSelect,
  selectedIoc = null,
  onRetry,
  retrying = false,
  allowJson = false,
  summary = {},
  queued = new Map(),
  onRetryQueued,
}: BatchResultsTableProps) {
  const rowIocs = new Set(results.map((r) => r.ioc));
  const rowless = [...queued.entries()].filter(([ioc]) => !rowIocs.has(ioc));
  const [filter, setFilter] = useState<RiskFilter>("all");
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const [status, setStatus] = useState<ActionStatus | null>(null);

  // New results (a new batch or a retry): start with nothing selected.
  useEffect(() => {
    setChecked(new Set());
    setStatus(null);
  }, [selectionKey]);

  const retryable = errors.filter((e) => e.error_type !== "validation_error").map((e) => e.ioc);

  function toggle(ioc: string) {
    setChecked((prev) => {
      const next = new Set(prev);
      if (next.has(ioc)) next.delete(ioc);
      else next.add(ioc);
      return next;
    });
  }

  async function copySelected() {
    const iocs = results.filter((r) => checked.has(r.ioc)).map((r) => r.ioc);
    try {
      if (!navigator.clipboard) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(iocs.join("\n"));
      setStatus({ tone: "ok", text: `${iocs.length} IOC kopyalandı.` });
    } catch {
      setStatus({ tone: "error", text: "Kopyalanamadı: tarayıcı panoya erişime izin vermedi." });
    }
  }

  function downloadCsv() {
    downloadTextFile(safeFilename(batchFileBase(), "csv"), batchToCsv(results, errors), "text/csv");
  }

  function downloadStix() {
    downloadTextFile(
      safeFilename(`${batchFileBase()}-stix`, "json"),
      JSON.stringify(toStixBundle(results), null, 2),
      "application/json",
    );
  }

  function downloadJson() {
    downloadTextFile(
      safeFilename(batchFileBase(), "json"),
      batchToJson({ results, errors, summary }),
      "application/json",
    );
  }
  const [sortKey, setSortKey] = useState<SortKey>("score");
  const [sortDir, setSortDir] = useState<SortDir>("desc");

  const filteredResults = useMemo(() => {
    let rows = results;
    if (filter === "missing") {
      rows = rows.filter((r) => rowCompletion(r).kind !== "complete");
    } else if (filter !== "all" && filter !== "failed") {
      rows = rows.filter(
        (r) => verdictLevel(r.risk, r.completion).toLowerCase() === filter,
      );
    }
    const sorted = [...rows].sort((a, b) => {
      let cmp = 0;
      if (sortKey === "ioc") cmp = a.ioc.localeCompare(b.ioc);
      else if (sortKey === "level")
        cmp = verdictLevel(a.risk, a.completion).localeCompare(
          verdictLevel(b.risk, b.completion),
        );
      else cmp = a.risk.score - b.risk.score;
      return sortDir === "asc" ? cmp : -cmp;
    });
    return sorted;
  }, [results, filter, sortKey, sortDir]);

  function toggleSort(key: SortKey) {
    if (sortKey === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir(key === "ioc" ? "asc" : "desc");
    }
  }

  const sortIndicator = (key: SortKey) =>
    sortKey === key ? (sortDir === "asc" ? " ▲" : " ▼") : "";

  const showFailed = filter === "all" || filter === "failed";
  const showResults = filter !== "failed";
  const visibleIocs = showResults ? filteredResults.map((r) => r.ioc) : [];
  const allVisibleChecked = visibleIocs.length > 0 && visibleIocs.every((ioc) => checked.has(ioc));
  const selectedCount = results.filter((r) => checked.has(r.ioc)).length;

  return (
    <Card title="Toplu Sonuçlar">
      {/* One bar: risk filters on the left, actions on the right (they wrap on phones). */}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="flex flex-wrap gap-1.5">
          {FILTERS.map((f) => (
            <button
              key={f.key}
              type="button"
              onClick={() => setFilter(f.key)}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                filter === f.key
                  ? "border-accent/50 bg-accent/10 text-accent"
                  : "border-surface-border bg-surface text-slate-400 hover:text-slate-200"
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            disabled={selectedCount === 0}
            onClick={() => void copySelected()}
            className={actionClass}
          >
            Seçilenleri kopyala ({selectedCount})
          </button>
          <button type="button" onClick={downloadCsv} className={actionClass}>
            CSV indir
          </button>
          {allowJson ? (
            <button type="button" onClick={downloadJson} className={actionClass}>
              JSON indir
            </button>
          ) : null}
          {allowJson ? (
            <button type="button" onClick={downloadStix} className={actionClass}>
              STIX indir
            </button>
          ) : null}
          {onRetry && retryable.length > 0 ? (
            <button
              type="button"
              disabled={retrying}
              onClick={() => onRetry(retryable)}
              className={`${actionClass} border-indigo-400/45 bg-indigo-500/[0.12] text-indigo-100`}
            >
              {retrying ? "Yeniden deneniyor…" : `Başarısızları yeniden dene (${retryable.length})`}
            </button>
          ) : null}
        </div>
      </div>
      {status ? (
        <p
          data-testid="batch-action-status"
          role="status"
          className={`mb-2 text-right text-xs ${status.tone === "ok" ? "text-green-300" : "text-risk-high"}`}
        >
          {status.text}
        </p>
      ) : null}

      {showResults ? (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-surface-border text-xs uppercase tracking-wide text-slate-500">
                <th className="w-8 px-1.5 py-2 sm:px-2">
                  <input
                    type="checkbox"
                    aria-label="Görünen sonuçların tümünü seç"
                    checked={allVisibleChecked}
                    disabled={visibleIocs.length === 0}
                    onChange={() =>
                      setChecked((prev) => {
                        const next = new Set(prev);
                        visibleIocs.forEach((ioc) => (allVisibleChecked ? next.delete(ioc) : next.add(ioc)));
                        return next;
                      })
                    }
                    className="h-4 w-4 accent-accent"
                  />
                </th>
                <th className="px-1.5 py-2 sm:px-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("ioc")}
                    className="hover:text-slate-200"
                  >
                    IOC{sortIndicator("ioc")}
                  </button>
                </th>
                <th className="hidden px-1.5 py-2 sm:table-cell sm:px-2">Tür</th>
                <th className="hidden px-1.5 py-2 sm:table-cell sm:px-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("score")}
                    className="hover:text-slate-200"
                  >
                    Skor{sortIndicator("score")}
                  </button>
                </th>
                <th className="px-1.5 py-2 sm:px-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("level")}
                    className="hover:text-slate-200"
                  >
                    Seviye{sortIndicator("level")}
                  </button>
                </th>
                <th className="hidden px-1.5 py-2 sm:table-cell sm:px-2">Provider'lar</th>
                <th className="hidden px-1.5 py-2 sm:table-cell sm:px-2">İnceleme</th>
                <th className="hidden px-1.5 py-2 sm:table-cell sm:px-2">Rapor</th>
                {onSelect ? <th className="px-1.5 py-2 sm:px-2">Detay</th> : null}
              </tr>
            </thead>
            <tbody>
              {filteredResults.length === 0 ? (
                <tr>
                  <td
                    colSpan={onSelect ? 9 : 8}
                    className="px-2 py-4 text-center text-slate-500"
                  >
                    Bu filtreyle eşleşen sonuç yok.
                  </td>
                </tr>
              ) : (
                filteredResults.map((r, i) => {
                  const missing = rowCompletion(r);
                  const level = verdictLevel(r.risk, r.completion);
                  return (
                  <tr
                    key={`${r.ioc}-${i}`}
                    className={`border-b border-surface-border/60 ${
                      selectedIoc === r.ioc || checked.has(r.ioc) ? "bg-accent/5" : ""
                    }`}
                  >
                    <td className="px-1.5 py-2 sm:px-2">
                      <input
                        type="checkbox"
                        aria-label={`${r.ioc} seç`}
                        checked={checked.has(r.ioc)}
                        onChange={() => toggle(r.ioc)}
                        className="h-4 w-4 accent-accent"
                      />
                    </td>
                    <td className="px-1.5 py-2 sm:px-2">
                      <div title={r.ioc} className="max-w-[8.5rem] truncate font-mono text-xs text-slate-200 sm:max-w-[16rem] sm:text-sm">
                        {revealInvisible(r.ioc)}
                      </div>
                      {/* Below sm the Tür, Skor and İnceleme columns are hidden: their values move here. */}
                      <div className="mt-0.5 text-[11px] text-slate-500 sm:hidden">
                        {r.ioc_type} · skor {Math.round(r.risk.score)}
                        {humanReviewFlag(r) ? (
                          <span className="text-risk-medium">
                            {" · "}
                            <span aria-hidden="true">⚠</span> inceleme
                          </span>
                        ) : null}
                      </div>
                    </td>
                    <td className="hidden px-1.5 py-2 text-slate-400 sm:table-cell sm:px-2">{r.ioc_type}</td>
                    <td className="hidden px-1.5 py-2 font-mono text-slate-200 sm:table-cell sm:px-2">
                      {Math.round(r.risk.score)}
                    </td>
                    <td className="px-1.5 py-2 sm:px-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {/* VirusTotal missing: its label replaces an unsettled (unknown) level. */}
                        {missing.kind === "primary" && level === "UNKNOWN" ? null : (
                          <RiskLevelBadge level={level} size="sm" />
                        )}
                        {missing.kind === "primary" ? <CompletionPill view={missing} /> : null}
                        {missing.kind === "minor" ? <MinorNotes view={missing} /> : null}
                        {queued.has(r.ioc) ? (
                          <QueuedNote ioc={r.ioc} count={queued.get(r.ioc) ?? 0} onRetry={onRetryQueued} />
                        ) : null}
                        {r.risk.evidence_status === "insufficient_data" ? (
                          <span
                            className="rounded-sm border border-risk-medium/40 bg-risk-medium/10 px-1.5 py-0.5 text-[11px] font-medium text-risk-medium"
                            title="Karar için yeterli kanıt yok; düşük skor güvenli olduğu anlamına gelmez."
                          >
                            Yetersiz veri
                          </span>
                        ) : null}
                        {r.risk.evidence_status === "partial" && missing.kind === "complete" ? (
                          <span
                            className="rounded-sm border border-slate-600/50 bg-slate-700/20 px-1.5 py-0.5 text-[11px] font-medium text-slate-300"
                            title={`Kısmi kapsam: ${
                              (r.risk.unavailable_providers ?? []).join(", ") ||
                              "bazı provider'lar"
                            } yanıt vermedi; sonuç yanıt veren provider'lara dayanıyor.`}
                          >
                            Kısmi
                          </span>
                        ) : null}
                      </div>
                    </td>
                    <td className="hidden px-1.5 py-2 text-slate-400 sm:table-cell sm:px-2">
                      {r.providers.length}
                    </td>
                    <td className="hidden px-1.5 py-2 sm:table-cell sm:px-2">
                      {humanReviewFlag(r) ? (
                        <span
                          className="text-risk-medium"
                          role="img"
                          aria-label="İnsan incelemesi gerekli"
                          title="İnsan incelemesi gerekli"
                        >
                          ⚠
                        </span>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                    <td className="hidden px-1.5 py-2 sm:table-cell sm:px-2">
                      {r.report_id ? (
                        <Link
                          to={`/reports/${r.report_id}`}
                          className="text-accent hover:underline"
                        >
                          görüntüle
                        </Link>
                      ) : (
                        <span className="text-slate-600">—</span>
                      )}
                    </td>
                    {onSelect ? (
                      <td className="px-1.5 py-2 sm:px-2">
                        <button
                          type="button"
                          onClick={() => onSelect(r)}
                          aria-pressed={selectedIoc === r.ioc}
                          aria-label={`${r.ioc} için detaylı raporu göster`}
                          data-testid="batch-detail-button"
                          className={`rounded-md border px-2 py-0.5 text-xs font-medium transition-colors ${
                            selectedIoc === r.ioc
                              ? "border-accent/50 bg-accent/10 text-accent"
                              : "border-surface-border text-slate-300 hover:text-slate-100"
                          }`}
                        >
                          Detay
                        </button>
                      </td>
                    ) : null}
                  </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      ) : null}

      {showResults && rowless.length > 0 ? (
        <div className="mt-4" data-testid="queued-list">
          <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
            Sırada bekleyenler ({rowless.length})
          </p>
          <ul className="space-y-1.5">
            {rowless.map(([ioc, count]) => (
              <li
                key={ioc}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-indigo-400/25 bg-indigo-500/[0.05] p-2.5"
              >
                <p className="break-all font-mono text-sm text-slate-200">{revealInvisible(ioc)}</p>
                <QueuedNote ioc={ioc} count={count} onRetry={onRetryQueued} />
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {showFailed && errors.length > 0 ? (
        <div className="mt-4">
          <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-risk-critical">
            Başarısız kayıtlar ({errors.length})
          </p>
          <ul className="space-y-1.5">
            {errors.map((err, i) => (
              <li
                key={i}
                className="rounded-md border border-risk-critical/30 bg-risk-critical/5 p-2.5"
              >
                <p className="break-all font-mono text-sm text-slate-200">
                  {revealInvisible(err.ioc)}
                </p>
                <p className="text-xs text-risk-critical">
                  {/* Backend-sanitised message — rendered as plain text. */}
                  {errorTypeLabel(err.error_type)}: {toDisplayString(err.message)}
                </p>
                {typeof err.request_id === "string" ? (
                  <p className="mt-0.5 font-mono text-[11px] text-slate-600">
                    request_id: {err.request_id}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </Card>
  );
}
