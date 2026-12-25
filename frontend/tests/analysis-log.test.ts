/**
 * Tab-scoped analysis log behind the Cache page: how many analyses came from
 * the cache, how many provider queries that saved, and when each IOC's cache
 * entry expires. sessionStorage only, per user, cleared on logout, validated
 * on read; capped so a busy tab stays small.
 */
import { beforeEach, describe, expect, it } from "vitest";

import {
  MAX_LOG_ENTRIES,
  analysisLogKey,
  clearAllAnalysisLogs,
  logAnalyses,
  readAnalysisLog,
} from "@/lib/analysisLog";
import type { EnrichmentDTO } from "@/types/api";

function dto(ioc: string, fromCache: boolean, providers = 3, timestamp = "2026-11-10T08:00:00Z"): EnrichmentDTO {
  return {
    ioc, ioc_type: "ipv4",
    risk: { score: 44, level: "MEDIUM", reasons: [] },
    providers: Array.from({ length: providers }, (_, i) => ({ name: `p${i}`, status: "success", data_summary: {} })),
    mitre: [], meta: { from_cache: fromCache, timestamp },
  } as unknown as EnrichmentDTO;
}

beforeEach(() => sessionStorage.clear());

describe("analysis log", () => {
  it("counts analyses, cache hits and the provider queries a hit saved", () => {
    logAnalyses("ayse", [dto("1.1.1.1", false, 3)]);
    logAnalyses("ayse", [dto("1.1.1.1", true, 3), dto("2.2.2.2", true, 2)]);
    const log = readAnalysisLog("ayse");
    expect(log.counts).toEqual({ analyses: 3, hits: 2, saved: 5 });
  });

  it("keeps one entry per IOC (the latest), with when its cache entry was written", () => {
    logAnalyses("ayse", [dto("1.1.1.1", false, 3, "2026-11-10T08:00:00Z")]);
    logAnalyses("ayse", [dto("1.1.1.1", true, 3, "2026-11-10T08:00:00Z")]);
    const { entries } = readAnalysisLog("ayse");
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({ ioc: "1.1.1.1", fromCache: true, writtenAt: Date.parse("2026-11-10T08:00:00Z"), level: "MEDIUM" });
  });

  it("tags a batch with one run id and label", () => {
    logAnalyses("ayse", [dto("a.example", false), dto("b.example", false)], { id: "run-1", at: 1000 });
    const { entries } = readAnalysisLog("ayse");
    expect(entries.map((e) => e.runId)).toEqual(["run-1", "run-1"]);
    expect(entries[0].runAt).toBe(1000);
  });

  it("falls back to now when the timestamp is missing or invalid", () => {
    const before = Date.now();
    logAnalyses("ayse", [dto("1.1.1.1", false, 1, "not-a-date")]);
    expect(readAnalysisLog("ayse").entries[0].writtenAt).toBeGreaterThanOrEqual(before);
  });

  it(`keeps at most ${1000} IOCs, dropping the oldest`, () => {
    expect(MAX_LOG_ENTRIES).toBe(1000);
    const many = Array.from({ length: MAX_LOG_ENTRIES + 5 }, (_, i) => dto(`10.0.${Math.floor(i / 250)}.${i % 250}`, false, 1));
    logAnalyses("ayse", many);
    const { entries } = readAnalysisLog("ayse");
    expect(entries).toHaveLength(MAX_LOG_ENTRIES);
    expect(entries.some((e) => e.ioc === "10.0.0.0")).toBe(false);
  });

  it("is per user and ignores corrupt data", () => {
    logAnalyses("ayse", [dto("1.1.1.1", false)]);
    expect(readAnalysisLog("mehmet").entries).toEqual([]);
    sessionStorage.setItem(analysisLogKey("ayse"), "{nope");
    expect(readAnalysisLog("ayse")).toEqual({ counts: { analyses: 0, hits: 0, saved: 0 }, entries: [] });
    sessionStorage.setItem(analysisLogKey("ayse"), JSON.stringify({
      counts: { analyses: -1, hits: "x", saved: 2 },
      entries: [{ ioc: 5 }, { ioc: "ok.example", fromCache: true, writtenAt: 1, level: "LOW", runId: null, runAt: null }],
    }));
    const log = readAnalysisLog("ayse");
    expect(log.counts).toEqual({ analyses: 0, hits: 0, saved: 2 });
    expect(log.entries.map((e) => e.ioc)).toEqual(["ok.example"]);
  });

  it("is cleared for every user on logout, leaving other keys alone", () => {
    logAnalyses("ayse", [dto("1.1.1.1", false)]);
    sessionStorage.setItem("unrelated", "keep");
    clearAllAnalysisLogs();
    expect(readAnalysisLog("ayse").entries).toEqual([]);
    expect(sessionStorage.getItem("unrelated")).toBe("keep");
  });
});
