/**
 * Dashboard numbers: this tab's analysis log summary and the account's own
 * provider-key coverage (strict own-key mode). Pure functions, no I/O.
 */
import { describe, expect, it } from "vitest";

import type { LogEntry } from "@/lib/analysisLog";
import { keyCoverage, tabSummary } from "@/lib/dashboardStats";

const entry = (ioc: string, level: string, fromCache = false): LogEntry => ({
  ioc, level, fromCache, writtenAt: 0, runId: null, runAt: null,
});

describe("tabSummary", () => {
  it("counts the tab's analyses per risk level and the ones that need attention", () => {
    const summary = tabSummary({
      counts: { analyses: 5, hits: 2, saved: 9 },
      entries: [entry("a", "CRITICAL"), entry("b", "high"), entry("c", "MEDIUM"), entry("d", "LOW"), entry("e", "weird")],
    });
    expect(summary.indicators).toBe(5);
    expect(summary.byLevel).toEqual({ CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 1, UNKNOWN: 1 });
    expect(summary.attention).toBe(2);
  });

  it("reports the cache hit rate over all analyses and the provider queries saved", () => {
    const summary = tabSummary({ counts: { analyses: 8, hits: 2, saved: 7 }, entries: [] });
    expect(summary.analyses).toBe(8);
    expect(summary.hitRate).toBe(25);
    expect(summary.saved).toBe(7);
  });

  it("has no hit rate before the first analysis", () => {
    expect(tabSummary({ counts: { analyses: 0, hits: 0, saved: 0 }, entries: [] }).hitRate).toBeNull();
  });
});

describe("keyCoverage", () => {
  it("sums the score weights of the verified providers and suggests the heaviest missing one", () => {
    const coverage = keyCoverage(["virustotal", "abuseipdb"]);
    expect(coverage).toMatchObject({ verified: 2, total: 6, maxScore: 60 });
    expect(coverage.next).toEqual({ id: "otx", name: "AlienVault OTX", weight: 15 });
  });

  it("ignores unknown and repeated provider ids", () => {
    expect(keyCoverage(["virustotal", "virustotal", "nope"])).toMatchObject({ verified: 1, maxScore: 35 });
  });

  it("has nothing to suggest when every provider is covered", () => {
    const coverage = keyCoverage(["virustotal", "abuseipdb", "otx", "shodan", "greynoise", "zerobounce"]);
    expect(coverage).toMatchObject({ verified: 6, maxScore: 100, next: null });
  });
});
