import { describe, expect, it } from "vitest";

import { humanReviewCause, needsHumanReview, noKnownThreat, verdictLevel } from "@/lib/verdict";
import type { EnrichmentDTO, RiskDTO } from "@/types/api";

const risk = (extra: Partial<RiskDTO>): RiskDTO => ({ score: 5, level: "LOW", reasons: [], ...extra });

describe("verdictLevel", () => {
  it("takes the backend verdict when present", () => {
    expect(verdictLevel(risk({ verdict: "UNKNOWN", evidence_status: "insufficient_data" }))).toBe("UNKNOWN");
    expect(verdictLevel(risk({ verdict: "LOW", evidence_status: "complete" }))).toBe("LOW");
    expect(verdictLevel(risk({ level: "HIGH", score: 60, verdict: "HIGH" }))).toBe("HIGH");
  });

  it("treats insufficient evidence as unknown on older results without a verdict", () => {
    expect(verdictLevel(risk({ evidence_status: "insufficient_data" }))).toBe("UNKNOWN");
    expect(verdictLevel(risk({ evidence_status: "partial" }))).toBe("LOW");
    expect(verdictLevel(risk({}))).toBe("LOW");
  });

  it("falls back safely on missing or odd values", () => {
    expect(verdictLevel(null)).toBe("UNKNOWN");
    expect(verdictLevel(risk({ verdict: "bogus" as never }))).toBe("UNKNOWN");
    expect(verdictLevel(risk({ verdict: null, level: "medium" }))).toBe("MEDIUM");
  });
});

describe("needsHumanReview", () => {
  const dto = (r: Partial<RiskDTO>, ai: boolean | null) =>
    ({ risk: risk(r), ai_analysis: ai === null ? null : { requires_human_review: ai } }) as unknown as EnrichmentDTO;

  it("is the scorer's flag OR the AI's", () => {
    expect(needsHumanReview(dto({ requires_human_review: true }, false))).toBe(true);
    expect(needsHumanReview(dto({ requires_human_review: false }, true))).toBe(true);
    expect(needsHumanReview(dto({ requires_human_review: null }, null))).toBe(false);
    expect(needsHumanReview(dto({ requires_human_review: "yes" as never }, null))).toBe(false);
  });
});

describe("noKnownThreat", () => {
  it("is true only when the backend says so", () => {
    expect(noKnownThreat(risk({ no_known_threat: true }))).toBe(true);
    expect(noKnownThreat(risk({ no_known_threat: false }))).toBe(false);
    expect(noKnownThreat(risk({ no_known_threat: null }))).toBe(false);
    expect(noKnownThreat(risk({}))).toBe(false);
  });
});

describe("humanReviewCause", () => {
  const SCANNER = "Bilinen internet tarayıcısı (Censys, AbuseIPDB domain): 3 VT engine için 50 puanlık taban bu yüzden uygulanmadı — insan incelemesi gerekli.";
  const CONFLICT = "Çelişkili kanıt: 12 VT engine malicious diyor, GreyNoise RIOT güvenilir diyor — insan incelemesi gerekli.";
  const dto = (r: Partial<RiskDTO>, ai: boolean | null = null) =>
    ({ risk: risk(r), ai_analysis: ai === null ? null : { requires_human_review: ai } }) as unknown as EnrichmentDTO;

  it("is null when no review is needed", () => {
    expect(humanReviewCause(dto({ requires_human_review: false, review_cause: null }))).toBeNull();
  });

  it("takes the backend's review_cause (everyday view: reasons are empty)", () => {
    expect(humanReviewCause(dto({ requires_human_review: true, review_cause: "scanner", reasons: [] }))).toBe("scanner");
    expect(humanReviewCause(dto({ requires_human_review: true, review_cause: "conflict", reasons: [] }))).toBe("conflict");
  });

  it("does not read the cause from reason text", () => {
    expect(humanReviewCause(dto({ requires_human_review: true, review_cause: "scanner", reasons: [CONFLICT] }))).toBe("scanner");
    expect(humanReviewCause(dto({ requires_human_review: true, reasons: [SCANNER] }))).toBe("other");
    expect(humanReviewCause(dto({ requires_human_review: true, reasons: [CONFLICT] }))).toBe("other");
  });

  it("stays neutral for older results, odd values and AI-only review", () => {
    expect(humanReviewCause(dto({ requires_human_review: true, reasons: [] }))).toBe("other");
    expect(humanReviewCause(dto({ requires_human_review: true, review_cause: "bogus" as never }))).toBe("other");
    expect(humanReviewCause(dto({ requires_human_review: null, review_cause: null }, true))).toBe("other");
  });
});
