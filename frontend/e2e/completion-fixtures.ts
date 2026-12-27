/**
 * Mocked API answers for the provider completion E2E specs (no real provider).
 * Shapes follow docs/superpowers/specs/2026-12-26-provider-completion-design.md.
 */
import type { Page, Route } from "@playwright/test";

import { installApiMock } from "./mock";

export type RowKind = "pending" | "daily" | "failed" | "minor" | "high" | "done";

export function json(route: Route, body: unknown) {
  return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
}

function missing(name: string, state: "pending" | "failed", reason: string, wait: number | null) {
  return { name, state, reason, retry_after_seconds: state === "pending" ? wait : null, attempts: state === "failed" ? 3 : 0, max_attempts: 3 };
}

function completionFor(kind: RowKind) {
  switch (kind) {
    case "pending":
      return { state: "pending", retryable: true, retry_after_seconds: 20, providers: [missing("VirusTotal", "pending", "minute_limit", 20)] };
    case "daily":
      return { state: "pending", retryable: true, retry_after_seconds: 3600, providers: [missing("VirusTotal", "pending", "daily_quota", 3600)] };
    case "failed":
      return { state: "failed", retryable: true, retry_after_seconds: null, providers: [missing("VirusTotal", "failed", "attempts_exhausted", null)] };
    case "minor":
      return { state: "pending", retryable: true, retry_after_seconds: 20, providers: [missing("Shodan", "pending", "temporary_error", 20)] };
    default:
      return null;
  }
}

export function row(ioc: string, kind: RowKind, audience = "everyday") {
  const vtMissing = kind === "pending" || kind === "daily" || kind === "failed";
  const high = kind === "high";
  return {
    ioc,
    ioc_type: "ipv4",
    risk: {
      score: high ? 78 : 9,
      level: high ? "HIGH" : "LOW",
      verdict: high ? "HIGH" : "LOW",
      reasons: high ? ["AbuseIPDB: yüksek kötüye kullanım güveni (95)"] : [],
      evidence_status: kind === "done" || high ? "complete" : "partial",
      unavailable_providers: vtMissing ? ["VirusTotal"] : [],
      no_known_threat: kind === "done",
    },
    providers: [
      { name: "AbuseIPDB", status: "success", data_summary: { abuse_confidence_score: high ? 95 : 4 }, response_time_ms: 210 },
      { name: "VirusTotal", status: vtMissing ? "rate_limited" : "success", data_summary: vtMissing ? {} : { malicious: 0, harmless: 70 }, response_time_ms: 180 },
    ],
    mitre: [],
    meta: { audience },
    report_id: kind === "done" ? `0a1b2c3d-0000-4000-8000-${ioc.split(".").pop()!.padStart(12, "0")}` : null,
    completion: completionFor(kind),
  };
}

export interface CompletionSummaryOver {
  pending?: number;
  failed?: number;
  daily_quota?: number;
  next_batch_size?: number;
  retry_after_seconds?: number;
  estimated_seconds?: number | null;
}

export function completionSummary(over: CompletionSummaryOver = {}) {
  return { pending: 0, failed: 0, daily_quota: 0, next_batch_size: 4, retry_after_seconds: 20, estimated_seconds: 0, ...over };
}

export function batchAnswer(
  results: ReturnType<typeof row>[],
  over: CompletionSummaryOver = {},
  errors: Array<{ ioc: string; error_type: string; message: string }> = [],
) {
  return {
    results,
    errors,
    summary: {
      total: results.length + errors.length,
      unique: results.length + errors.length,
      success: results.length,
      failed: 0,
      duplicates_removed: 0,
      completion: completionSummary({
        pending: results.filter((r) => r.completion?.state === "pending").length,
        failed: results.filter((r) => r.completion?.state === "failed").length,
        ...over,
      }),
    },
  };
}

export interface BatchMock {
  /** Bodies of the completion requests (the first analysis excluded). */
  completionBodies: Array<{ iocs: string[]; use_cache?: boolean }>;
}

/**
 * A logged-in plain user, VirusTotal at 4 requests a minute, and a batch
 * endpoint: `first` answers the analysis, `next` each completion request.
 */
export async function mockBatch(
  page: Page,
  first: unknown,
  next: (body: { iocs: string[] }) => unknown = (body) => ({
    results: body.iocs.map((ioc) => row(ioc, "done")),
    errors: [],
    summary: { completion: completionSummary() },
  }),
): Promise<BatchMock> {
  const mock: BatchMock = { completionBodies: [] };
  await installApiMock(page, { authed: true, role: "user" });
  await page.route("**/api/v1/providers", (route) =>
    json(route, {
      ai_enabled: false,
      providers: [
        { name: "VirusTotal", enabled: true, configured: true, status: "ready", last_error: null, requests_per_minute: 4 },
        { name: "AbuseIPDB", enabled: true, configured: true, status: "ready", last_error: null, requests_per_minute: 60 },
      ],
    }),
  );
  let answered = false;
  await page.route("**/api/v1/enrich/batch", (route) => {
    const body = route.request().postDataJSON() as { iocs: string[]; use_cache?: boolean };
    if (!answered) {
      answered = true;
      return json(route, first);
    }
    mock.completionBodies.push(body);
    return json(route, next(body));
  });
  return mock;
}
