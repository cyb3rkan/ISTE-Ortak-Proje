/**
 * Batch results as downloadable files (built in the browser, never uploaded).
 *
 * CSV: RFC 4180 quoting, CRLF rows, UTF-8 BOM (Excel shows Turkish letters),
 * and OWASP CSV-injection protection — a cell starting with = + - @ tab or
 * CR is prefixed with ' so a spreadsheet shows it as text instead of running it.
 */
import type { BatchEnrichResponse, BatchErrorItem, EnrichmentDTO } from "@/types/api";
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
  "error_type", "error_message",
];

function resultRow(r: EnrichmentDTO): unknown[] {
  const coverage = r.risk.provider_coverage;
  // Scorer's flag OR the AI's; "no" only when one of them answered and none asks for review.
  const answered = typeof r.risk.requires_human_review === "boolean" || typeof r.ai_analysis?.requires_human_review === "boolean";
  const review = needsHumanReview(r) ? true : answered ? false : undefined;
  return [
    r.ioc, r.ioc_type, verdictLevel(r.risk), Math.round(r.risk.score), r.risk.detection_confidence,
    r.risk.evidence_status, coverage?.responded, coverage?.queried,
    review === true ? "yes" : review === false ? "no" : "", r.report_id, "", "",
  ];
}

function errorRow(e: BatchErrorItem): unknown[] {
  return [e.ioc, "", "", "", "", "", "", "", "", "", e.error_type, e.message];
}

export function batchToCsv(results: readonly EnrichmentDTO[], errors: readonly BatchErrorItem[]): string {
  const rows = [HEADER, ...results.map(resultRow), ...errors.map(errorRow)];
  return `﻿${rows.map((row) => row.map(csvCell).join(",")).join("\r\n")}`;
}

export function batchToJson(response: BatchEnrichResponse, now: Date = new Date()): string {
  return JSON.stringify(
    { generated_at: now.toISOString(), summary: response.summary, results: response.results, errors: response.errors },
    null,
    2,
  );
}

/** `toplu-analiz-20261110-0830` (local time). */
export function batchFileBase(now: Date = new Date()): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `toplu-analiz-${now.getFullYear()}${p(now.getMonth() + 1)}${p(now.getDate())}-${p(now.getHours())}${p(now.getMinutes())}`;
}
