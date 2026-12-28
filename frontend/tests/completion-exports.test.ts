/** CSV, JSON ve STIX çıktıları eksik ve tamamlanamayan provider'ları `completion` alanından yazar. */
import { describe, expect, it } from "vitest";

import { batchToCsv, batchToJson } from "@/lib/batchExport";
import { toStixBundle } from "@/lib/stix";
import type { EnrichmentDTO } from "@/types/api";

function row(ioc: string, over: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc,
    ioc_type: "ipv4",
    risk: { score: 12, level: "LOW", verdict: "LOW", reasons: [] },
    providers: [],
    mitre: [],
    meta: {},
    ...over,
  };
}

const PENDING = row("45.33.32.1", {
  completion: {
    state: "pending",
    retryable: true,
    retry_after_seconds: 52,
    providers: [{ name: "VirusTotal", state: "pending", reason: "minute_limit", retry_after_seconds: 52, attempts: 0, max_attempts: 3 }],
  },
});
const FAILED = row("45.33.32.2", {
  completion: {
    state: "failed",
    retryable: true,
    retry_after_seconds: null,
    providers: [
      { name: "VirusTotal", state: "failed", reason: "attempts_exhausted", retry_after_seconds: null, attempts: 3, max_attempts: 3 },
      { name: "Shodan", state: "failed", reason: "provider_error", retry_after_seconds: null, attempts: 0, max_attempts: 3 },
    ],
  },
});
const DONE = row("45.33.32.3");

function csvRows(csv: string): string[][] {
  return csv.replace(/^\uFEFF/, "").split("\r\n").map((line) => line.split(","));
}

describe("CSV", () => {
  it("adds completion columns at the end and marks missing providers", () => {
    const rows = csvRows(batchToCsv([PENDING, FAILED, DONE], []));
    const header = rows[0];
    expect(header.slice(-2)).toEqual(["completion_state", "missing_providers"]);
    const at = (r: string[], col: string) => r[header.indexOf(col)];
    expect(at(rows[1], "completion_state")).toBe("pending");
    expect(at(rows[1], "missing_providers")).toBe("VirusTotal:pending:minute_limit");
    expect(at(rows[2], "completion_state")).toBe("failed");
    expect(at(rows[2], "missing_providers")).toBe("VirusTotal:failed:attempts_exhausted; Shodan:failed:provider_error");
    expect(at(rows[3], "completion_state")).toBe("complete");
    expect(at(rows[3], "missing_providers")).toBe("");
  });

  it("does not write a settled LOW for a row waiting for VirusTotal", () => {
    const rows = csvRows(batchToCsv([PENDING, DONE], []));
    const level = rows[0].indexOf("risk_level");
    expect(rows[1][level]).toBe("UNKNOWN");
    expect(rows[2][level]).toBe("LOW");
  });
});

describe("JSON", () => {
  it("keeps completion on each result, with null waits (like saved reports), and counts the whole list", () => {
    const out = JSON.parse(
      batchToJson(
        { results: [PENDING, FAILED, DONE], errors: [], summary: { total: 3, completion: { pending: 1, failed: 0, daily_quota: 0, next_batch_size: 4, retry_after_seconds: 52, estimated_seconds: 52 } } },
        new Date("2026-12-26T09:00:00Z"),
      ),
    );
    expect(out.results[0].completion.state).toBe("pending");
    expect(out.results[0].completion.retry_after_seconds).toBeNull();
    expect(out.results[0].completion.providers[0].retry_after_seconds).toBeNull();
    expect(out.results[2].completion ?? null).toBeNull();
    expect(out.completion).toEqual({ pending: 1, failed: 1, complete: 1, daily_quota: 0, monthly_quota: 0 });
    // The first response's per-request completion summary would be stale here.
    expect(out.summary.completion).toBeUndefined();
    expect(out.summary.total).toBe(3);
  });
});

describe("STIX", () => {
  it("labels indicators whose providers are missing and keeps the detail in an x_ property", () => {
    const bundle = toStixBundle([PENDING, FAILED, DONE], new Date("2026-12-26T09:00:00Z"));
    const indicators = bundle.objects.filter((o) => o.type === "indicator");
    const [p, f, d] = indicators;
    expect(p.labels).toEqual(expect.arrayContaining(["risk-unknown", "completion-pending", "missing-virustotal"]));
    expect(p.description).toMatch(/VirusTotal bekleniyor/);
    expect(p.x_ioc_enricher_completion).toEqual({
      state: "pending",
      providers: [{ name: "VirusTotal", state: "pending", reason: "minute_limit" }],
    });
    expect(f.labels).toEqual(expect.arrayContaining(["completion-failed", "missing-virustotal", "missing-shodan"]));
    expect(f.description).toMatch(/VirusTotal tamamlanamadı/);
    expect(d.labels).toEqual(["risk-low", "score-12"]);
    expect(d.x_ioc_enricher_completion).toBeUndefined();
  });
});
