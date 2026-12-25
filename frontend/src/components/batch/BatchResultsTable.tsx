import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";

import { Card } from "@/components/common/Card";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { batchFileBase, batchToCsv, batchToJson } from "@/lib/batchExport";
import { downloadTextFile, safeFilename } from "@/lib/download";
import { normalizeRiskLevel } from "@/lib/format";
import { toStixBundle } from "@/lib/stix";
import { revealInvisible, toDisplayString } from "@/lib/safeRender";
import type { BatchEnrichResponse, BatchErrorItem, EnrichmentDTO } from "@/types/api";

type RiskFilter = "all" | "critical" | "high" | "medium" | "low" | "failed";
type SortKey = "ioc" | "score" | "level";
type SortDir = "asc" | "desc";

interface BatchResultsTableProps {
  results: EnrichmentDTO[];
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
  { key: "failed", label: "Başarısız" },
];

// Backend error codes -> Turkish labels. Unknown codes are shown verbatim so
// new error types are never hidden.
const ERROR_TYPE_LABELS: Record<string, string> = {
  validation_error: "Doğrulama hatası",
  execution_error: "İşlem hatası",
  deadline_exceeded: "Süre aşımı",
  unknown_error: "Beklenmeyen hata",
};

function errorTypeLabel(code: string): string {
  return ERROR_TYPE_LABELS[code] ?? code;
}

function humanReviewFlag(result: EnrichmentDTO): boolean {
  return result.ai_analysis?.requires_human_review === true;
}

export function BatchResultsTable({
  results,
  errors,
  onSelect,
  selectedIoc = null,
  onRetry,
  retrying = false,
  allowJson = false,
  summary = {},
}: BatchResultsTableProps) {
  const [filter, setFilter] = useState<RiskFilter>("all");
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const [status, setStatus] = useState<ActionStatus | null>(null);

  // New results (a new batch or a retry): start with nothing selected.
  useEffect(() => {
    setChecked(new Set());
    setStatus(null);
  }, [results]);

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
    if (filter !== "all" && filter !== "failed") {
      rows = rows.filter(
        (r) => normalizeRiskLevel(r.risk.level).toLowerCase() === filter,
      );
    }
    const sorted = [...rows].sort((a, b) => {
      let cmp = 0;
      if (sortKey === "ioc") cmp = a.ioc.localeCompare(b.ioc);
      else if (sortKey === "level")
        cmp = normalizeRiskLevel(a.risk.level).localeCompare(
          normalizeRiskLevel(b.risk.level),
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
                <th className="w-8 px-2 py-2">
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
                <th className="px-2 py-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("ioc")}
                    className="hover:text-slate-200"
                  >
                    IOC{sortIndicator("ioc")}
                  </button>
                </th>
                <th className="px-2 py-2">Tür</th>
                <th className="px-2 py-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("score")}
                    className="hover:text-slate-200"
                  >
                    Skor{sortIndicator("score")}
                  </button>
                </th>
                <th className="px-2 py-2">
                  <button
                    type="button"
                    onClick={() => toggleSort("level")}
                    className="hover:text-slate-200"
                  >
                    Seviye{sortIndicator("level")}
                  </button>
                </th>
                <th className="px-2 py-2">Provider'lar</th>
                <th className="px-2 py-2">İnceleme</th>
                <th className="px-2 py-2">Rapor</th>
                {onSelect ? <th className="px-2 py-2">Detay</th> : null}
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
                filteredResults.map((r, i) => (
                  <tr
                    key={`${r.ioc}-${i}`}
                    className={`border-b border-surface-border/60 ${
                      selectedIoc === r.ioc || checked.has(r.ioc) ? "bg-accent/5" : ""
                    }`}
                  >
                    <td className="px-2 py-2">
                      <input
                        type="checkbox"
                        aria-label={`${r.ioc} seç`}
                        checked={checked.has(r.ioc)}
                        onChange={() => toggle(r.ioc)}
                        className="h-4 w-4 accent-accent"
                      />
                    </td>
                    <td className="max-w-[16rem] truncate px-2 py-2 font-mono text-slate-200">
                      {revealInvisible(r.ioc)}
                    </td>
                    <td className="px-2 py-2 text-slate-400">{r.ioc_type}</td>
                    <td className="px-2 py-2 font-mono text-slate-200">
                      {Math.round(r.risk.score)}
                    </td>
                    <td className="px-2 py-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <RiskLevelBadge level={r.risk.level} size="sm" />
                        {r.risk.evidence_status === "insufficient_data" ? (
                          <span
                            className="rounded-sm border border-risk-medium/40 bg-risk-medium/10 px-1.5 py-0.5 text-[11px] font-medium text-risk-medium"
                            title="Hiçbir provider kullanılabilir sonuç döndürmedi; düşük skor güvenli olduğu anlamına gelmez."
                          >
                            Yetersiz veri
                          </span>
                        ) : null}
                        {r.risk.evidence_status === "partial" ? (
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
                    <td className="px-2 py-2 text-slate-400">
                      {r.providers.length}
                    </td>
                    <td className="px-2 py-2">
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
                    <td className="px-2 py-2">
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
                      <td className="px-2 py-2">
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
                ))
              )}
            </tbody>
          </table>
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
