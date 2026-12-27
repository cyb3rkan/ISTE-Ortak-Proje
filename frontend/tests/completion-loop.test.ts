/**
 * Tamamlama döngüsü, sahte saat ve sahte API ile (gerçek VirusTotal yok).
 * Kurallar: docs/superpowers/specs/2026-12-26-provider-completion-design.md
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, NetworkError } from "@/lib/api";
import { runCompletionLoop } from "@/lib/completionLoop";
import type { CompletionHint, LoopStatus } from "@/lib/completionLoop";
import type { BatchEnrichRequest, BatchEnrichResponse, EnrichmentDTO } from "@/types/api";

const IPS = Array.from({ length: 50 }, (_, i) => `45.33.32.${i + 1}`);

function pendingRow(ioc: string, reason: "minute_limit" | "daily_quota" = "minute_limit"): EnrichmentDTO {
  return {
    ioc,
    ioc_type: "ipv4",
    risk: { score: 12, level: "LOW", verdict: "LOW", reasons: [] },
    providers: [],
    mitre: [],
    meta: {},
    completion: {
      state: "pending",
      retryable: true,
      retry_after_seconds: 52,
      providers: [{ name: "VirusTotal", state: "pending", reason, retry_after_seconds: 52, attempts: 0, max_attempts: 3 }],
    },
  };
}

function doneRow(ioc: string): EnrichmentDTO {
  return { ...pendingRow(ioc), completion: null, report_id: `r-${ioc}` };
}

function summary(over: Record<string, unknown> = {}) {
  return { completion: { pending: 0, failed: 0, daily_quota: 0, next_batch_size: 4, retry_after_seconds: 60, estimated_seconds: 0, ...over } };
}

/** A fake server holding the list: each request completes what it was sent. */
function fakeServer(initialPending: string[]) {
  const pending = new Set(initialPending);
  const requests: Array<{ at: number; body: BatchEnrichRequest }> = [];
  const send = vi.fn(async (body: BatchEnrichRequest, _signal?: AbortSignal): Promise<BatchEnrichResponse> => {
    requests.push({ at: Date.now(), body });
    body.iocs.forEach((ioc) => pending.delete(ioc));
    return { results: body.iocs.map(doneRow), errors: [], summary: summary() };
  });
  return { pending, requests, send };
}

const BASE: BatchEnrichRequest = { iocs: IPS, ioc_type: "auto", use_cache: false, save_report_format: "json" };

interface Harness {
  statuses: LoopStatus[];
  applied: BatchEnrichResponse[];
  controller: AbortController;
  done: Promise<void>;
}

function start(
  send: (body: BatchEnrichRequest, signal: AbortSignal) => Promise<BatchEnrichResponse>,
  pending: () => string[],
  hint: CompletionHint,
  base: BatchEnrichRequest = BASE,
): Harness {
  const statuses: LoopStatus[] = [];
  const applied: BatchEnrichResponse[] = [];
  const controller = new AbortController();
  const done = runCompletionLoop({
    base,
    hint,
    pending,
    apply: (r) => applied.push(r),
    report: (s) => statuses.push(s),
    send,
    signal: controller.signal,
  });
  return { statuses, applied, controller, done };
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date("2026-12-26T09:00:00Z"));
});
afterEach(() => vi.useRealTimers());

describe("runCompletionLoop", () => {
  it("completes 50 IOCs with 12 requests in about 12 minutes, always with use_cache: true", async () => {
    const t0 = Date.now();
    const server = fakeServer(IPS.slice(4));
    const h = start(server.send, () => [...server.pending], { notBefore: t0 + 52_000, batchSize: 4 });

    await vi.advanceTimersByTimeAsync(51_000);
    expect(server.send).not.toHaveBeenCalled(); // waits the server's retry_after first
    await vi.advanceTimersByTimeAsync(20 * 60_000);
    await h.done;

    expect(server.requests).toHaveLength(12);
    for (const { body } of server.requests) {
      expect(body.use_cache).toBe(true); // even though the first request used false
      expect(body.save_report_format).toBe("json");
      expect(body.ioc_type).toBe("auto");
      expect(body.iocs.length).toBeLessThanOrEqual(4);
    }
    const last = server.requests[server.requests.length - 1].at;
    // 46 pending → 12 requests: the first after 52 s, then one a minute (= the server's 712 s estimate).
    expect((last - t0) / 1000).toBe(52 + 11 * 60);
    expect(h.statuses[h.statuses.length - 1]).toEqual({ phase: "done" });
    expect(h.applied).toHaveLength(12);
  });

  it("sends at most next_batch_size IOCs and follows the server's next wait", async () => {
    const pending = new Set(IPS.slice(0, 10));
    const send = vi.fn(async (body: BatchEnrichRequest): Promise<BatchEnrichResponse> => {
      body.iocs.forEach((ioc) => pending.delete(ioc));
      return { results: body.iocs.map(doneRow), errors: [], summary: summary({ next_batch_size: 2, retry_after_seconds: 30 }) };
    });
    start(send, () => [...pending], { notBefore: Date.now(), batchSize: 3 });
    await vi.advanceTimersByTimeAsync(0);
    expect(send.mock.calls[0][0].iocs).toHaveLength(3);
    await vi.advanceTimersByTimeAsync(29_000);
    expect(send).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(send).toHaveBeenCalledTimes(2);
    expect(send.mock.calls[1][0].iocs).toHaveLength(2);
  });

  it("waits the 429 response's retry_after_seconds, then continues", async () => {
    const server = fakeServer(IPS.slice(0, 2));
    let calls = 0;
    const send = vi.fn(async (body: BatchEnrichRequest, signal: AbortSignal) => {
      calls += 1;
      if (calls === 1) {
        throw new ApiError("Too many", 429, { type: "about:blank", title: "Too Many Requests", status: 429, detail: "slow down", retry_after_seconds: 45 });
      }
      return server.send(body, signal);
    });
    const h = start(send, () => [...server.pending], { notBefore: Date.now(), batchSize: 4 });
    await vi.advanceTimersByTimeAsync(0);
    expect(send).toHaveBeenCalledTimes(1);
    const waiting = h.statuses.filter((s) => s.phase === "waiting").pop();
    expect(waiting).toMatchObject({ phase: "waiting", nextAt: Date.now() + 45_000 });
    await vi.advanceTimersByTimeAsync(44_000);
    expect(send).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1_000);
    await h.done;
    expect(send).toHaveBeenCalledTimes(2);
    expect(server.pending.size).toBe(0);
  });

  it("waits and continues after a short connection error or a 5xx", async () => {
    const server = fakeServer(IPS.slice(0, 2));
    let calls = 0;
    const send = vi.fn(async (body: BatchEnrichRequest, signal: AbortSignal) => {
      calls += 1;
      if (calls === 1) throw new NetworkError("Backend'e ulaşılamadı.");
      if (calls === 2) throw new ApiError("Bad gateway", 502, null);
      return server.send(body, signal);
    });
    const h = start(send, () => [...server.pending], { notBefore: Date.now(), batchSize: 4 });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.statuses.filter((s) => s.phase === "waiting").pop()).toMatchObject({ note: expect.stringMatching(/bağlantı/i) });
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    await h.done;
    expect(send).toHaveBeenCalledTimes(3);
    expect(h.statuses[h.statuses.length - 1]).toEqual({ phase: "done" });
  });

  it.each([
    [401, "Oturumunuzun süresi doldu."],
    [403, "Analiz için doğrulanmış bir provider API key'i gerekli."],
  ])("stops on %i and says why", async (status, detail) => {
    const send = vi.fn(async () => {
      throw new ApiError(detail, status, { type: "about:blank", title: "x", status, detail });
    });
    const h = start(send, () => ["1.1.1.1"], { notBefore: Date.now(), batchSize: 4 });
    await vi.advanceTimersByTimeAsync(0);
    await h.done;
    expect(h.statuses[h.statuses.length - 1]).toEqual({ phase: "stopped", reason: detail });
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("stops when the user's IOC quota is used up (quota_exceeded)", async () => {
    const send = vi.fn(
      async (body: BatchEnrichRequest): Promise<BatchEnrichResponse> => ({
        results: [],
        errors: body.iocs.map((ioc) => ({ ioc, error_type: "quota_exceeded", message: "Daily IOC quota exceeded" })),
        summary: summary({ pending: 0 }),
      }),
    );
    const h = start(send, () => ["1.1.1.1", "2.2.2.2"], { notBefore: Date.now(), batchSize: 4 });
    await vi.advanceTimersByTimeAsync(0);
    await h.done;
    expect(h.applied).toHaveLength(1); // the errors are still shown in the list
    expect(h.statuses[h.statuses.length - 1]).toMatchObject({ phase: "stopped", reason: expect.stringMatching(/kota/i) });
  });

  it("stops retrying an IOC that keeps failing in the request itself", async () => {
    const send = vi.fn(
      async (body: BatchEnrichRequest): Promise<BatchEnrichResponse> => ({
        results: [],
        errors: body.iocs.map((ioc) => ({ ioc, error_type: "execution_error", message: "boom" })),
        summary: summary({ retry_after_seconds: 20 }),
      }),
    );
    const h = start(send, () => ["1.1.1.1"], { notBefore: Date.now(), batchSize: 4 });
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    await h.done;
    expect(send).toHaveBeenCalledTimes(3);
    expect(h.statuses[h.statuses.length - 1]).toEqual({ phase: "done" });
  });

  it("sends a 'busy' IOC again with the next request and never gives up on it", async () => {
    let calls = 0;
    const pending = new Set(["1.1.1.1"]);
    const send = vi.fn(async (body: BatchEnrichRequest): Promise<BatchEnrichResponse> => {
      calls += 1;
      if (calls <= 4) {
        return { results: [], errors: body.iocs.map((ioc) => ({ ioc, error_type: "busy", message: "in progress" })), summary: summary({ pending: 1 }) };
      }
      body.iocs.forEach((ioc) => pending.delete(ioc));
      return { results: body.iocs.map(doneRow), errors: [], summary: summary() };
    });
    const h = start(send, () => [...pending], { notBefore: Date.now(), batchSize: 4 });
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    await h.done;
    expect(send).toHaveBeenCalledTimes(5); // more than the 3-failure cap: busy is not a failure
    expect(h.statuses[h.statuses.length - 1]).toEqual({ phase: "done" });
  });

  it("reports a daily-quota wait instead of a countdown and keeps waiting", async () => {
    const pending = new Set(["1.1.1.1"]);
    const send = vi.fn(
      async (): Promise<BatchEnrichResponse> => ({
        results: [pendingRow("1.1.1.1", "daily_quota")],
        errors: [],
        summary: summary({ pending: 1, daily_quota: 1, retry_after_seconds: 3600, estimated_seconds: null }),
      }),
    );
    const h = start(send, () => [...pending], { notBefore: Date.now(), batchSize: 4 });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.statuses.filter((s) => s.phase === "waiting").pop()).toMatchObject({ dailyQuota: true, nextAt: Date.now() + 3_600_000 });
    await vi.advanceTimersByTimeAsync(3_600_000);
    expect(send).toHaveBeenCalledTimes(2);
    h.controller.abort();
    await h.done;
  });

  it("stops on abort and ignores a response that arrives late", async () => {
    let resolve!: (r: BatchEnrichResponse) => void;
    const send = vi.fn((_body: BatchEnrichRequest, _signal: AbortSignal) => new Promise<BatchEnrichResponse>((r) => (resolve = r)));
    const h = start(send, () => ["1.1.1.1"], { notBefore: Date.now(), batchSize: 4 });
    await vi.advanceTimersByTimeAsync(0);
    expect(send).toHaveBeenCalledTimes(1);
    const signal = send.mock.calls[0][1];
    h.controller.abort();
    expect(signal.aborted).toBe(true);
    resolve({ results: [doneRow("1.1.1.1")], errors: [], summary: summary() });
    await h.done;
    expect(h.applied).toHaveLength(0);
  });

  it("stops while waiting without sending anything", async () => {
    const send = vi.fn();
    const h = start(send, () => ["1.1.1.1"], { notBefore: Date.now() + 60_000, batchSize: 4 });
    await vi.advanceTimersByTimeAsync(10_000);
    h.controller.abort();
    await vi.advanceTimersByTimeAsync(120_000);
    await h.done;
    expect(send).not.toHaveBeenCalled();
  });

  it("keeps the hint up to date so a resumed loop waits the remaining time", async () => {
    const server = fakeServer(IPS.slice(0, 8));
    const hint: CompletionHint = { notBefore: Date.now(), batchSize: 4 };
    const h = start(server.send, () => [...server.pending], hint);
    await vi.advanceTimersByTimeAsync(0);
    expect(hint).toEqual({ notBefore: Date.now() + 60_000, batchSize: 4 });
    h.controller.abort();
    await h.done;
  });
});
