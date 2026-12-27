/**
 * The list shown on the batch page and the loop that completes its missing
 * provider answers (lib/completionLoop).
 *
 * - `begin` shows a new batch at once and starts the loop when rows are pending.
 * - `stop` (Durdur) aborts the wait or the request in flight; `resume`
 *   (Devam et) waits only what is left of the server's wait.
 * - `busy` (another request is looking the IOC up) is not a failure: the IOC
 *   is "sırada bekliyor" and goes out again with the next request. After
 *   MAX_BUSY_IN_A_ROW busy answers in a row it is no longer sent by itself;
 *   `retryQueued` sends it again on the user's request.
 * - `reset` (a new analysis), leaving the page and a change of the signed-in
 *   user end the loop. An aborted loop never touches the list again, so a late
 *   answer cannot overwrite a newer one.
 */
import { useCallback, useEffect, useRef, useState } from "react";

import { enrichBatch } from "@/lib/api";
import { MAX_BUSY_IN_A_ROW, isBusyError, isCompletable, mergeCompletion } from "@/lib/completion";
import { runCompletionLoop } from "@/lib/completionLoop";
import type { CompletionHint, LoopStatus } from "@/lib/completionLoop";
import type { BatchEnrichRequest, BatchEnrichResponse } from "@/types/api";

export type CompletionPhase = "idle" | "waiting" | "sending" | "paused" | "stopped" | "done";

export interface CompletionState {
  phase: CompletionPhase;
  /** Epoch ms of the next request while waiting. */
  nextAt: number | null;
  /** IOCs per request (the server's next_batch_size). */
  batchSize: number;
  /** Short note after a 429 or a connection error. */
  note: string | null;
  /** The server's last summary says only the daily quota is awaited. */
  dailyQuota: boolean;
  /** Why the loop stopped by itself (401/403, quota…). */
  reason: string | null;
}

const DEFAULT_BATCH = 4;
const DEFAULT_WAIT_SECONDS = 20;
const IDLE: CompletionState = { phase: "idle", nextAt: null, batchSize: DEFAULT_BATCH, note: null, dailyQuota: false, reason: null };

interface LoopRef {
  controller: AbortController | null;
  base: BatchEnrichRequest | null;
  hint: CompletionHint;
}

export interface BatchCompletion {
  view: BatchEnrichResponse | null;
  /** IOC → busy answers in a row ("sırada bekliyor"); a row may exist or not yet. */
  queued: ReadonlyMap<string, number>;
  state: CompletionState;
  /** A new batch answer: show it and complete what is missing. */
  begin: (request: BatchEnrichRequest, response: BatchEnrichResponse) => void;
  /** Change the shown list (e.g. merge a retry of failed IOCs). */
  update: (fn: (prev: BatchEnrichResponse | null) => BatchEnrichResponse | null) => void;
  stop: () => void;
  resume: () => void;
  /** End the loop and clear the list (a new analysis starts). */
  reset: () => void;
  /** Count the busy answers of a response made outside the loop (a manual retry of failures). */
  noteBusy: (response: BatchEnrichResponse) => void;
  /** Send a queued IOC again (after MAX_BUSY_IN_A_ROW busy answers). */
  retryQueued: (ioc: string) => void;
}

export function useBatchCompletion(owner: string): BatchCompletion {
  const [view, setView] = useState<BatchEnrichResponse | null>(null);
  const viewRef = useRef<BatchEnrichResponse | null>(null);
  const [queued, setQueuedState] = useState<ReadonlyMap<string, number>>(new Map());
  const queuedRef = useRef<ReadonlyMap<string, number>>(new Map());
  const setQueued = useCallback((next: ReadonlyMap<string, number>) => {
    queuedRef.current = next;
    setQueuedState(next);
  }, []);
  const running = useRef(false);

  /** busy → one more in a row; an answer clears the IOC from the queue. */
  const noteBusy = useCallback(
    (response: BatchEnrichResponse) => {
      const next = new Map(queuedRef.current);
      for (const r of response.results) next.delete(r.ioc);
      for (const e of response.errors) {
        // Another error breaks the streak; it is shown with the failures instead.
        if (isBusyError(e)) next.set(e.ioc, (next.get(e.ioc) ?? 0) + 1);
        else next.delete(e.ioc);
      }
      setQueued(next);
    },
    [setQueued],
  );
  const [state, setState] = useState<CompletionState>(IDLE);
  const loop = useRef<LoopRef>({ controller: null, base: null, hint: { notBefore: 0, batchSize: DEFAULT_BATCH } });

  const update = useCallback((fn: (prev: BatchEnrichResponse | null) => BatchEnrichResponse | null) => {
    const next = fn(viewRef.current);
    viewRef.current = next;
    setView(next);
  }, []);

  const abort = useCallback(() => {
    loop.current.controller?.abort();
    loop.current.controller = null;
  }, []);

  const launch = useCallback(() => {
    const l = loop.current;
    if (!l.base) return;
    abort();
    const controller = new AbortController();
    l.controller = controller;
    const live = () => !controller.signal.aborted;
    void runCompletionLoop({
      base: l.base,
      hint: l.hint,
      signal: controller.signal,
      send: enrichBatch,
      pending: () => {
        const rows = viewRef.current?.results ?? [];
        const known = new Set(rows.map((r) => r.ioc));
        const q = queuedRef.current;
        const due = (ioc: string) => (q.get(ioc) ?? 0) < MAX_BUSY_IN_A_ROW;
        const rowless = [...q.keys()].filter((ioc) => !known.has(ioc));
        return [...rows.filter(isCompletable).map((r) => r.ioc), ...rowless].filter(due);
      },
      apply: (response) => {
        if (!live()) return;
        update((prev) => (prev ? mergeCompletion(prev, response) : prev));
        noteBusy(response);
      },
      report: (status: LoopStatus) => {
        if (!live()) return;
        running.current = status.phase === "waiting" || status.phase === "sending";
        setState((prev) => {
          const batchSize = l.hint.batchSize;
          switch (status.phase) {
            case "waiting":
              return { ...prev, phase: "waiting", nextAt: status.nextAt, note: status.note, dailyQuota: status.dailyQuota, reason: null, batchSize };
            case "sending":
              return { ...prev, phase: "sending", nextAt: null, batchSize };
            case "stopped":
              return { ...prev, phase: "stopped", nextAt: null, note: null, reason: status.reason, batchSize };
            default:
              return { ...prev, phase: "done", nextAt: null, note: null, reason: null, batchSize };
          }
        });
      },
    });
  }, [abort, update, noteBusy]);

  const begin = useCallback(
    (request: BatchEnrichRequest, response: BatchEnrichResponse) => {
      abort();
      // A busy IOC is not a failure: it waits for the loop like a pending row.
      setQueued(new Map());
      noteBusy(response);
      update(() => ({ ...response, errors: response.errors.filter((e) => !isBusyError(e)) }));
      const summary = response.summary?.completion;
      const wait = typeof summary?.retry_after_seconds === "number" ? summary.retry_after_seconds : DEFAULT_WAIT_SECONDS;
      const batchSize = typeof summary?.next_batch_size === "number" && summary.next_batch_size > 0 ? summary.next_batch_size : DEFAULT_BATCH;
      loop.current.base = request;
      loop.current.hint = { notBefore: Date.now() + wait * 1000, batchSize };
      setState({ ...IDLE, batchSize });
      if (queuedRef.current.size > 0 || response.results.some(isCompletable)) launch();
    },
    [abort, launch, update, setQueued, noteBusy],
  );

  const stop = useCallback(() => {
    abort();
    running.current = false;
    setState((prev) => ({ ...prev, phase: "paused", nextAt: null, note: null }));
  }, [abort]);

  const resume = useCallback(() => {
    // The server's wait still holds: the hint keeps when the next request may go.
    launch();
  }, [launch]);

  const reset = useCallback(() => {
    abort();
    loop.current.base = null;
    running.current = false;
    update(() => null);
    setQueued(new Map());
    setState(IDLE);
  }, [abort, update, setQueued]);

  const retryQueued = useCallback(
    (ioc: string) => {
      // Back to zero: the IOC is due again; a rowless one stays in the queue.
      setQueued(new Map(queuedRef.current).set(ioc, 0));
      if (!running.current) launch();
    },
    [launch, setQueued],
  );

  const noteBusyOutside = useCallback(
    (response: BatchEnrichResponse) => {
      noteBusy(response);
      if (!running.current && response.errors.some(isBusyError)) launch();
    },
    [noteBusy, launch],
  );

  // Leaving the page ends the loop.
  useEffect(() => abort, [abort]);

  // Signing out (or in as someone else) ends it too, and the previous
  // account's list is not left on the screen.
  const firstOwner = useRef(owner);
  useEffect(() => {
    if (owner === firstOwner.current) return;
    firstOwner.current = owner;
    reset();
  }, [owner, reset]);

  return { view, queued, state, begin, update, stop, resume, reset, noteBusy: noteBusyOutside, retryQueued };
}
