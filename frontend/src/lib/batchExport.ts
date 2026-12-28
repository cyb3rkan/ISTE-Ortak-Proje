/**
 * Batch results as downloadable files (built in the browser, never uploaded).
 *
 * CSV: RFC 4180 quoting, CRLF rows, UTF-8 BOM (Excel shows Turkish letters),
 * and OWASP CSV-injection protection — a cell starting with = + - @ tab or
 * CR is prefixed with ' so a spreadsheet shows it as text instead of running it.
 */
import { listProgress } from "@/lib/completion";
import type { BatchEnrichResponse, BatchErrorItem, CompletionDTO, EnrichmentDTO } from "@/types/api";
import { needsHumanReview, verdictLevel } from "@/lib/verdict";

const FORMULA_START = /^[=+\-@\t\r]/;

export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  let text = String(value);
  if (FORMULA_START.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

const HEADER = [
  "ioc", "ioc_type", "risk_level", "risk_score", "detection_confidence", "evidence_status",
  "providers_responded", "providers_queried", "requires_human_review", "report_id",
  "error_type", "error_message", "completion_state", "missing_providers",
];

/** "VirusTotal:pending:minute_limit; Shodan:failed:provider_error" (empty when nothing is missing). */
function missingProviders(completion: CompletionDTO | null | undefined): string {
  return (completion?.providers ?? []).map((p) => `${p.name}:${p.state}:${p.reason}`).join("; ");
}

function completionState(completion: CompletionDTO | null | undefined): string {
  return completion && (completion.providers ?? []).length > 0 ? completion.state : "complete";
}

function resultRow(r: EnrichmentDTO): unknown[] {
  const coverage = r.risk.provider_coverage;
  // Scorer's flag OR the AI's; "no" only when one of them answered and none asks for review.
  const answered = typeof r.risk.requires_human_review === "boolean" || typeof r.ai_analysis?.requires_human_review === "boolean";
  const review = needsHumanReview(r) ? true : answered ? false : undefined;
  return [
    r.ioc, r.ioc_type, verdictLevel(r.risk, r.completion), Math.round(r.risk.score), r.risk.detection_confidence,
    r.risk.evidence_status, coverage?.responded, coverage?.queried,
    review === true ? "yes" : review === false ? "no" : "", r.report_id, "", "",
    completionState(r.completion), missingProviders(r.completion),
  ];
}

function errorRow(e: BatchErrorItem): unknown[] {
  return [e.ioc, "", "", "", "", "", "", "", "", "", e.error_type, e.message, "", ""];
}

export function batchToCsv(results: readonly EnrichmentDTO[], errors: readonly BatchErrorItem[]): string {
  const rows = [HEADER, ...results.map(resultRow), ...errors.map(errorRow)];
  return `﻿${rows.map((row) => row.map(csvCell).join(",")).join("\r\n")}`;
}

/** A file is a snapshot: waits are null in it, as in saved JSON reports. */
function withoutWaits(r: EnrichmentDTO): EnrichmentDTO {
  if (!r.completion) return r;
  return {
    ...r,
    completion: {
      ...r.completion,
      retry_after_seconds: null,
      providers: (r.completion.providers ?? []).map((p) => ({ ...p, retry_after_seconds: null })),
    },
  };
}

export function batchToJson(response: BatchEnrichResponse, now: Date = new Date()): string {
  // summary.completion of the first response covers only that request: the
  // list-wide counts replace it.
  const { completion: _perRequest, ...summary } = response.summary;
  const p = listProgress(response.results);
  return JSON.stringify(
    {
      generated_at: now.toISOString(),
      summary,
      completion: { pending: p.pending, failed: p.failed, complete: p.done - p.doneWithoutQuota, daily_quota: p.dailyQuota, monthly_quota: p.doneWithoutQuota },
      results: response.results.map(withoutWaits),
      errors: response.errors,
    },
    null,
    2,
  );
}

/** `toplu-analiz-20261110-0830` (local time). */
export function batchFileBase(now: Date = new Date()): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `toplu-analiz-${now.getFullYear()}${p(now.getMonth() + 1)}${p(now.getDate())}-${p(now.getHours())}${p(now.getMinutes())}`;
}
