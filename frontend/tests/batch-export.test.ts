/**
 * Batch results leave the browser only as files the user downloads.
 * CSV cells that a spreadsheet would run as a formula are neutralised
 * (OWASP CSV injection).
 */
import { describe, expect, it } from "vitest";

import { batchToCsv, batchToJson, csvCell } from "@/lib/batchExport";
import type { BatchErrorItem, EnrichmentDTO } from "@/types/api";

function result(ioc: string, score: number, level: string): EnrichmentDTO {
  return {
    ioc,
    ioc_type: "ipv4",
    risk: {
      score, level, reasons: [], detection_confidence: 0.65, evidence_status: "partial",
      provider_coverage: { queried: 5, responded: 2, failed: 0, not_found: 0 },
    },
    providers: [],
    mitre: [],
    ai_analysis: { requires_human_review: true } as EnrichmentDTO["ai_analysis"],
    meta: {},
    report_id: "r-1",
  } as unknown as EnrichmentDTO;
}

describe("csvCell", () => {
  it.each([
    ["=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"],
    ['=HYPERLINK("http://x","y")', `"'=HYPERLINK(""http://x"",""y"")"`],
    ["+1+1", "'+1+1"],
    ["-2", "'-2"],
    ["@SUM(A1)", "'@SUM(A1)"],
    ["\tx", "'\tx"],
    ['a "quoted", value', '"a ""quoted"", value"'],
    ["line\nbreak", '"line\nbreak"'],
    ["8.8.8.8", "8.8.8.8"],
    [42, "42"],
    [null, ""],
  ])("%j → %j", (input, output) => {
    expect(csvCell(input)).toBe(output);
  });
});

describe("batchToCsv", () => {
  it("writes a header, one row per result and per failure", () => {
    const errors: BatchErrorItem[] = [{ ioc: "=bad", error_type: "validation_error", message: "Invalid IOC." }];
    const csv = batchToCsv([result("9.9.9.9", 90, "CRITICAL")], errors);
    const lines = csv.replace(/^﻿/, "").split("\r\n");
    expect(csv.startsWith("﻿")).toBe(true); // Excel opens UTF-8 (Turkish letters) correctly
    expect(lines[0]).toBe(
      "ioc,ioc_type,risk_level,risk_score,detection_confidence,evidence_status,providers_responded,providers_queried,requires_human_review,report_id,error_type,error_message,completion_state,missing_providers",
    );
    expect(lines[1]).toBe("9.9.9.9,ipv4,CRITICAL,90,0.65,partial,2,5,yes,r-1,,,complete,");
    expect(lines[2]).toBe("'=bad,,,,,,,,,,validation_error,Invalid IOC.,,");
  });
});

describe("batchToJson", () => {
  it("keeps the full response with a timestamp", () => {
    const parsed = JSON.parse(
      batchToJson({ results: [result("1.1.1.1", 10, "LOW")], errors: [], summary: { total: 1 } }, new Date("2026-11-10T08:00:00Z")),
    );
    expect(parsed).toMatchObject({ generated_at: "2026-11-10T08:00:00.000Z", summary: { total: 1 } });
    expect(parsed.results[0].ioc).toBe("1.1.1.1");
  });
});
