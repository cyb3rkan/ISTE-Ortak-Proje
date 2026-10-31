/**
 * Request time budgets must cover the backend's own deadlines.
 *
 * An enrichment may legitimately take ~90 s on the backend (provider phase
 * up to IOC_DEADLINE_SECONDS=60 plus the AI call, GROQ_TIMEOUT_SECONDS=30);
 * a batch adds the 120 s batch budget. A 30 s client timeout aborted
 * successful analyses (seen live: OTX 26.8 s + AI 3.2 s = 30.03 s) and the
 * user saw an error instead of the AI analysis. Other calls keep 30 s.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { NetworkError, enrichBatch, enrichSingle, getProviders } from "@/lib/api";
import { config } from "@/lib/config";

function hangingFetch() {
  return vi.fn((_url: string, init: RequestInit) =>
    new Promise<Response>((_resolve, reject) => {
      init.signal?.addEventListener("abort", () =>
        reject(new DOMException("aborted", "AbortError")),
      );
    }),
  );
}

let fetchMock: ReturnType<typeof hangingFetch>;

beforeEach(() => {
  vi.useFakeTimers();
  fetchMock = hangingFetch();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

async function abortedAfter(promise: Promise<unknown>, ms: number): Promise<boolean> {
  let settled = false;
  promise.catch(() => undefined).finally(() => { settled = true; });
  await vi.advanceTimersByTimeAsync(ms);
  return settled;
}

describe("request time budgets", () => {
  it("budgets cover the backend deadlines", () => {
    // 60 s providers + 30 s AI + one 429 retry (5 s + 30 s) = 125 s.
    expect(config.enrichTimeoutMs).toBeGreaterThanOrEqual(130_000);
    // 120 s batch budget + one IOC in flight (125 s).
    expect(config.batchTimeoutMs).toBeGreaterThanOrEqual(250_000);
    expect(config.requestTimeoutMs).toBe(30_000);
  });

  it("a single enrichment is not cut off at 30 s", async () => {
    const p = enrichSingle({ ioc: "8.8.8.8" });
    expect(await abortedAfter(p, 31_000)).toBe(false);
    expect(await abortedAfter(p, config.enrichTimeoutMs)).toBe(true);
    await expect(p).rejects.toBeInstanceOf(NetworkError);
  });

  it("a batch enrichment has the longest budget", async () => {
    const p = enrichBatch({ iocs: ["8.8.8.8"] });
    expect(await abortedAfter(p, config.enrichTimeoutMs + 1_000)).toBe(false);
    expect(await abortedAfter(p, config.batchTimeoutMs)).toBe(true);
    await expect(p).rejects.toBeInstanceOf(NetworkError);
  });

  it("other calls keep the 30 s budget", async () => {
    const p = getProviders();
    expect(await abortedAfter(p, 30_500)).toBe(true);
    await expect(p).rejects.toBeInstanceOf(NetworkError);
  });
});
