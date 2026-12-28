/**
 * Eksik provider sonuçları (docs/superpowers/specs/2026-12-26-provider-completion-design.md):
 * satır durumu, karar seviyesi, süre tahmini ve tamamlama yanıtının listeye
 * birleştirilmesi.
 */
import { describe, expect, it } from "vitest";

import {
  estimateBatchSeconds,
  formatDuration,
  isCompletable,
  listProgress,
  mergeCompletion,
  remainingSeconds,
  rowCompletion,
  vtRequestsPerMinute,
} from "@/lib/completion";
import { verdictLevel } from "@/lib/verdict";
import type { BatchEnrichResponse, CompletionDTO, EnrichmentDTO, ProviderCompletionDTO } from "@/types/api";

function missing(name: string, over: Partial<ProviderCompletionDTO> = {}): ProviderCompletionDTO {
  return { name, state: "pending", reason: "minute_limit", retry_after_seconds: 52, attempts: 0, max_attempts: 3, ...over };
}

function completion(providers: ProviderCompletionDTO[], over: Partial<CompletionDTO> = {}): CompletionDTO {
  const pending = providers.some((p) => p.state === "pending");
  return { state: pending ? "pending" : "failed", retryable: true, retry_after_seconds: pending ? 52 : null, providers, ...over };
}

function row(ioc: string, over: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc,
    ioc_type: "ipv4",
    risk: { score: 12, level: "LOW", verdict: "LOW", reasons: [], evidence_status: "partial" },
    providers: [],
    mitre: [],
    meta: {},
    completion: null,
    ...over,
  };
}

describe("rowCompletion", () => {
  it("is complete when the backend sends no completion (or an older result)", () => {
    expect(rowCompletion(row("1.1.1.1")).kind).toBe("complete");
    const { completion: _drop, ...older } = row("1.1.1.1");
    expect(rowCompletion(older as EnrichmentDTO).kind).toBe("complete");
  });

  it("says 'VirusTotal bekleniyor' for a pending VirusTotal", () => {
    const view = rowCompletion(row("1.1.1.1", { completion: completion([missing("VirusTotal")]) }));
    expect(view).toMatchObject({ kind: "primary", state: "pending", label: "VirusTotal bekleniyor" });
  });

  it("says 'VirusTotal tamamlanamadı' for a failed VirusTotal", () => {
    const view = rowCompletion(
      row("1.1.1.1", {
        completion: completion([missing("VirusTotal", { state: "failed", reason: "attempts_exhausted", retry_after_seconds: null, attempts: 3 })]),
      }),
    );
    expect(view).toMatchObject({ kind: "primary", state: "failed", label: "VirusTotal tamamlanamadı" });
  });

  it("gives a short label for narrow screens: 'VT bekliyor' / 'VT eksik'", () => {
    expect(rowCompletion(row("1.1.1.1", { completion: completion([missing("VirusTotal")]) }))).toMatchObject({
      shortLabel: "VT bekliyor",
    });
    const failed = rowCompletion(
      row("1.1.1.1", { completion: completion([missing("VirusTotal", { state: "failed", reason: "attempts_exhausted" })]) }),
    );
    expect(failed).toMatchObject({ shortLabel: "VT eksik" });
  });

  it("treats a missing extra source (Shodan, CrowdSec) as a minor note only", () => {
    const view = rowCompletion(
      row("1.1.1.1", {
        completion: completion([missing("Shodan"), missing("CrowdSec", { state: "failed", reason: "provider_error" })]),
      }),
    );
    expect(view).toMatchObject({ kind: "minor", notes: ["Shodan bekleniyor", "CrowdSec tamamlanamadı"] });
  });

  it("words a daily quota as an inference", () => {
    const view = rowCompletion(row("1.1.1.1", { completion: completion([missing("VirusTotal", { reason: "daily_quota" })]) }));
    expect(view).toMatchObject({ dailyQuota: true, detail: expect.stringMatching(/günlük kota dolmuş olabilir/) });
  });
});

describe("verdictLevel with completion", () => {
  it("never returns a settled LOW while VirusTotal is pending or failed", () => {
    const pending = row("1.1.1.1", { completion: completion([missing("VirusTotal")]) });
    expect(verdictLevel(pending.risk, pending.completion)).toBe("UNKNOWN");
    const failed = row("1.1.1.1", {
      completion: completion([missing("VirusTotal", { state: "failed", reason: "key_rejected", retry_after_seconds: null })]),
    });
    expect(verdictLevel(failed.risk, failed.completion)).toBe("UNKNOWN");
  });

  it("keeps a higher level: other sources already found a risk", () => {
    const high = row("1.1.1.1", {
      risk: { score: 70, level: "HIGH", verdict: "HIGH", reasons: [] },
      completion: completion([missing("VirusTotal")]),
    });
    expect(verdictLevel(high.risk, high.completion)).toBe("HIGH");
  });

  it("keeps LOW when only an extra source is missing", () => {
    const r = row("1.1.1.1", { completion: completion([missing("Shodan")]) });
    expect(verdictLevel(r.risk, r.completion)).toBe("LOW");
  });
});

describe("isCompletable", () => {
  it("is true only for pending results whose cache allows completion", () => {
    expect(isCompletable(row("a", { completion: completion([missing("VirusTotal")]) }))).toBe(true);
    expect(isCompletable(row("a", { completion: completion([missing("VirusTotal")], { retryable: false }) }))).toBe(false);
    expect(
      isCompletable(row("a", { completion: completion([missing("VirusTotal", { state: "failed", reason: "key_rejected" })]) })),
    ).toBe(false);
    expect(isCompletable(row("a"))).toBe(false);
  });
});

describe("time estimates", () => {
  it("estimates the batch before it starts: (ceil(VT IOCs / rpm) - 1) * 60", () => {
    const ips = Array.from({ length: 50 }, (_, i) => `45.33.32.${i + 1}`);
    expect(estimateBatchSeconds(ips, 4)).toBe(720);
    expect(estimateBatchSeconds(ips.slice(0, 4), 4)).toBe(0);
    expect(estimateBatchSeconds(ips.slice(0, 5), 4)).toBe(60);
  });

  it("leaves e-mail addresses out (VirusTotal does not check them)", () => {
    const list = ["a@example.com", "b@example.com", "1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"];
    expect(estimateBatchSeconds(list, 4)).toBe(60);
  });

  it("reads VirusTotal's pace from GET /providers", () => {
    expect(
      vtRequestsPerMinute({
        ai_enabled: false,
        providers: [
          { name: "AbuseIPDB", enabled: true, configured: true, status: "ready", requests_per_minute: 60 },
          { name: "VirusTotal", enabled: true, configured: true, status: "ready", requests_per_minute: 4 },
        ],
      }),
    ).toBe(4);
    expect(vtRequestsPerMinute(null)).toBeNull();
    expect(
      vtRequestsPerMinute({ ai_enabled: false, providers: [{ name: "VirusTotal", enabled: true, configured: true, status: "ready" }] }),
    ).toBeNull();
  });

  it("computes the remaining time from the whole list (matches the server example: 46 pending, 52 s → 712 s)", () => {
    expect(remainingSeconds({ pending: 46, waitSeconds: 52, batchSize: 4, rpm: 4, vtPending: true })).toBe(712);
    expect(remainingSeconds({ pending: 0, waitSeconds: 52, batchSize: 4, rpm: 4, vtPending: true })).toBe(0);
    expect(remainingSeconds({ pending: 3, waitSeconds: 10, batchSize: 4, rpm: 4, vtPending: true })).toBe(10);
  });

  it("formats durations in Turkish", () => {
    expect(formatDuration(720)).toBe("12 dk");
    expect(formatDuration(712)).toBe("11 dk 52 sn");
    expect(formatDuration(45)).toBe("45 sn");
    expect(formatDuration(0)).toBe("0 sn");
    expect(formatDuration(3720)).toBe("1 sa 2 dk");
  });
});

describe("mergeCompletion", () => {
  const base: BatchEnrichResponse = {
    results: [
      row("1.1.1.1", { completion: completion([missing("VirusTotal")]) }),
      row("2.2.2.2", { completion: completion([missing("VirusTotal")]) }),
      row("3.3.3.3"),
    ],
    errors: [],
    summary: { total: 3, unique: 3, success: 3, failed: 0, duplicates_removed: 0 },
  };

  it("replaces completed rows in place, keeps the order and takes the newest report_id", () => {
    const done = row("2.2.2.2", { report_id: "new-report", risk: { score: 3, level: "LOW", verdict: "LOW", reasons: [] } });
    const merged = mergeCompletion(base, {
      results: [done],
      errors: [],
      summary: { completion: { pending: 0, failed: 0, daily_quota: 0, next_batch_size: 4, retry_after_seconds: 20, estimated_seconds: 0 } },
    });
    expect(merged.results.map((r) => r.ioc)).toEqual(["1.1.1.1", "2.2.2.2", "3.3.3.3"]);
    expect(merged.results[1].report_id).toBe("new-report");
    expect(merged.results[1].completion).toBeNull();
    // The first response's counts stay; only success/failed follow the list.
    expect(merged.summary.total).toBe(3);
  });

  it("keeps the old row when the IOC failed in the completion request", () => {
    const merged = mergeCompletion(base, {
      results: [],
      errors: [{ ioc: "1.1.1.1", error_type: "quota_exceeded", message: "quota" }],
      summary: {},
    });
    expect(merged.results.map((r) => r.ioc)).toEqual(["1.1.1.1", "2.2.2.2", "3.3.3.3"]);
    expect(merged.errors).toHaveLength(1);
    // A later success clears the IOC's error.
    const again = mergeCompletion(merged, { results: [row("1.1.1.1")], errors: [], summary: {} });
    expect(again.errors).toHaveLength(0);
  });

  it("treats 'busy' (another request is looking the IOC up) as no news: no error, the row stays pending", () => {
    const merged = mergeCompletion(base, {
      results: [],
      errors: [{ ioc: "1.1.1.1", error_type: "busy", message: "in progress" }],
      summary: {},
    });
    expect(merged.errors).toHaveLength(0);
    expect(merged.results[0].completion?.state).toBe("pending");
  });

  it("counts the progress of the whole list", () => {
    const merged = mergeCompletion(base, {
      results: [row("2.2.2.2"), row("1.1.1.1", { completion: completion([missing("VirusTotal", { state: "failed", reason: "attempts_exhausted" })]) })],
      errors: [],
      summary: {},
    });
    expect(listProgress(merged.results)).toEqual({ total: 3, done: 2, pending: 0, failed: 1, monthlyQuota: 0, doneWithoutQuota: 0, dailyQuota: 0, vtPending: false, notRetryable: 0 });
    expect(listProgress(base.results)).toMatchObject({ total: 3, done: 1, pending: 2, failed: 0, vtPending: true });
  });
});
