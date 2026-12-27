/**
 * The completion loop of a batch (spec: "Frontend'in uyacağı kurallar").
 *
 * Wait the server's `retry_after_seconds`, send at most `next_batch_size`
 * pending IOCs to POST /enrich/batch, hand the response to the caller, repeat.
 * Every request uses `use_cache: true` (false would query fresh and cost
 * quota) with the first request's other options.
 *
 * - 429: wait that response's `retry_after_seconds`, continue.
 * - Connection error, timeout, 5xx: wait and continue.
 * - 401/403 and other client errors: stop and say why.
 * - `quota_exceeded` (the user's IOC quota): stop and say so.
 * - `busy` (another request is looking the IOC up): sent again next time;
 *   never counted as a failure.
 * Only the caller's abort (Durdur, leaving the page, a new analysis), an
 * error stop or no pending row left ends it. A response that arrives after
 * the abort is dropped, so it can never touch a newer list.
 */
import { ApiError, NetworkError, describeError } from "@/lib/api";
import { isBusyError } from "@/lib/completion";
import type { BatchCompletionSummary, BatchEnrichRequest, BatchEnrichResponse } from "@/types/api";

/** When the next request may go and how many IOCs it may carry. Updated by the loop. */
export interface CompletionHint {
  /** Epoch ms. */
  notBefore: number;
  batchSize: number;
}

export type LoopStatus =
  | { phase: "waiting"; nextAt: number; note: string | null; dailyQuota: boolean }
  | { phase: "sending" }
  | { phase: "stopped"; reason: string }
  | { phase: "done" };

export interface LoopOptions {
  /** The first request: its options are kept, `iocs` and `use_cache` are replaced. */
  base: BatchEnrichRequest;
  hint: CompletionHint;
  /** Pending IOCs of the current list, in list order. */
  pending: () => string[];
  apply: (response: BatchEnrichResponse) => void;
  report: (status: LoopStatus) => void;
  send: (body: BatchEnrichRequest, signal: AbortSignal) => Promise<BatchEnrichResponse>;
  signal: AbortSignal;
}

/** Wait after a connection error or 5xx; the server's own floor is 20 s too. */
export const TRANSIENT_WAIT_SECONDS = 20;
/** Fallback when a 429 carries no retry_after_seconds. */
const RATE_LIMIT_FALLBACK_SECONDS = 60;
/** An IOC that fails this many requests in a row is no longer sent. */
const MAX_REQUEST_FAILURES = 3;

export const QUOTA_STOP_REASON =
  "Günlük IOC analiz kotanız doldu; kalan satırlar kota yenilenince tamamlanabilir.";

class Aborted extends Error {}

function sleepUntil(at: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(new Aborted());
    const timer = setTimeout(done, Math.max(0, at - Date.now()));
    function done() {
      signal.removeEventListener("abort", stop);
      resolve();
    }
    function stop() {
      clearTimeout(timer);
      reject(new Aborted());
    }
    signal.addEventListener("abort", stop, { once: true });
  });
}

function completionSummary(response: BatchEnrichResponse): Partial<BatchCompletionSummary> {
  const c = response.summary?.completion;
  return c && typeof c === "object" ? (c as Partial<BatchCompletionSummary>) : {};
}

function positive(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? value : null;
}

function isTransient(err: unknown): boolean {
  if (err instanceof NetworkError) return true;
  return err instanceof ApiError && (err.status >= 500 || err.status === 408);
}

export async function runCompletionLoop(opts: LoopOptions): Promise<void> {
  const { base, hint, signal } = opts;
  const failures = new Map<string, number>();
  let note: string | null = null;
  let dailyQuota = false;

  const due = () => opts.pending().filter((ioc) => (failures.get(ioc) ?? 0) < MAX_REQUEST_FAILURES);

  try {
    for (;;) {
      if (signal.aborted) return;
      if (due().length === 0) {
        opts.report({ phase: "done" });
        return;
      }
      opts.report({ phase: "waiting", nextAt: hint.notBefore, note, dailyQuota });
      await sleepUntil(hint.notBefore, signal);

      const iocs = due().slice(0, Math.max(1, hint.batchSize));
      if (iocs.length === 0) continue;
      opts.report({ phase: "sending" });

      let response: BatchEnrichResponse;
      try {
        response = await opts.send({ ...base, iocs, use_cache: true }, signal);
      } catch (err: unknown) {
        if (signal.aborted) return;
        if (err instanceof ApiError && err.status === 429) {
          const wait = positive(err.problem?.retry_after_seconds) ?? RATE_LIMIT_FALLBACK_SECONDS;
          hint.notBefore = Date.now() + Math.ceil(wait) * 1000;
          note = "Çok fazla istek gönderildi; beklenip sürdürülecek.";
          continue;
        }
        if (isTransient(err)) {
          hint.notBefore = Date.now() + TRANSIENT_WAIT_SECONDS * 1000;
          note = `Bağlantı kurulamadı; ${TRANSIENT_WAIT_SECONDS} sn sonra yeniden denenecek.`;
          continue;
        }
        opts.report({ phase: "stopped", reason: describeError(err) });
        return;
      }
      if (signal.aborted) return; // late answer: the list may already be another one

      opts.apply(response);
      note = null;
      const answered = new Set(response.results.map((r) => r.ioc));
      const busy = new Set(response.errors.filter(isBusyError).map((e) => e.ioc));
      for (const ioc of iocs) {
        if (answered.has(ioc)) failures.delete(ioc);
        else if (!busy.has(ioc)) failures.set(ioc, (failures.get(ioc) ?? 0) + 1);
      }
      const summary = completionSummary(response);
      dailyQuota = (summary.daily_quota ?? 0) > 0 && summary.estimated_seconds === null;
      hint.batchSize = positive(summary.next_batch_size) ?? hint.batchSize;
      hint.notBefore = Date.now() + (positive(summary.retry_after_seconds) ?? TRANSIENT_WAIT_SECONDS) * 1000;

      if (response.errors.some((e) => e.error_type === "quota_exceeded")) {
        opts.report({ phase: "stopped", reason: QUOTA_STOP_REASON });
        return;
      }
    }
  } catch (err: unknown) {
    if (err instanceof Aborted || signal.aborted) return;
    opts.report({ phase: "stopped", reason: describeError(err) });
  }
}
