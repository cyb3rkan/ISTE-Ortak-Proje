/**
 * `describeError`: user-facing messages for problem responses.
 *
 *  - 429: a Turkish message (the backend detail is English) with the wait
 *    time from `retry_after_seconds` when present.
 *  - 422 request-validation: the per-field reasons (e.g. "yaygın parola"),
 *    not only the generic "a field failed validation".
 */
import { describe, expect, it } from "vitest";

import { ApiError, describeError } from "@/lib/api";
import type { ProblemDetails } from "@/types/api";

function apiError(problem: Partial<ProblemDetails> & { status: number }): ApiError {
  const full: ProblemDetails = {
    type: "https://errors.ioc-enricher.local/x",
    title: "x",
    detail: "server detail",
    ...problem,
  };
  return new ApiError(full.detail, full.status, full);
}

describe("describeError — busy (aynı IOC başka bir istekte sorgulanıyor)", () => {
  const BUSY_DETAIL = "Bu IOC başka bir istekte sorgulanıyor; birazdan tekrar deneyin.";

  it("says 'birazdan tekrar deneyin' for the lookup-busy problem type", () => {
    const msg = describeError(apiError({
      status: 429,
      type: "https://errors.ioc-enricher.local/lookup-busy",
      detail: "Another request is looking this IOC up.",
      retry_after_seconds: 5,
    }));
    expect(msg).toMatch(/birazdan tekrar deneyin/);
    expect(msg).toMatch(/başka bir istekte sorgulanıyor/);
    expect(msg).not.toMatch(/Çok fazla istek/);
  });

  it("goes by the type only: a rate-limit 429 is a rate limit whatever its detail says", () => {
    const msg = describeError(apiError({
      status: 429,
      type: "https://errors.ioc-enricher.local/rate-limit",
      detail: BUSY_DETAIL,
      retry_after_seconds: 5,
    }));
    expect(msg).toMatch(/Çok fazla istek/);
  });

  it("keeps the rate-limit message for an ordinary 429", () => {
    const msg = describeError(apiError({
      status: 429,
      type: "https://errors.ioc-enricher.local/rate-limit",
      detail: "IOC rate limit exceeded: slow down.",
      retry_after_seconds: 5,
    }));
    expect(msg).toMatch(/Çok fazla istek/);
  });
});

describe("describeError", () => {
  it("429 with a wait time", () => {
    const msg = describeError(apiError({
      status: 429,
      type: "https://errors.ioc-enricher.local/rate-limit",
      detail: "IOC rate limit exceeded: slow down.",
      retry_after_seconds: 42,
    }));
    expect(msg).toMatch(/42 saniye/);
    expect(msg).not.toMatch(/rate limit exceeded/i);
  });

  it("429 daily quota says so", () => {
    const msg = describeError(apiError({
      status: 429, detail: "Daily IOC quota exceeded. Try again later.", retry_after_seconds: 3600,
    }));
    expect(msg).toMatch(/günlük/i);
    expect(msg).toMatch(/60 dakika/);
  });

  it("429 without a wait time", () => {
    expect(describeError(apiError({ status: 429 }))).toMatch(/çok fazla istek/i);
  });

  it("422 lists the field reasons without pydantic's prefix", () => {
    const msg = describeError(apiError({
      status: 422,
      type: "https://errors.ioc-enricher.local/request-validation",
      detail: "Bir veya daha fazla alan doğrulamadan geçemedi.",
      errors: [
        { loc: ["body", "new_password"], msg: "Value error, bu parola sızdırılmış parola listelerinde yaygın olarak geçiyor", type: "value_error" },
      ],
    }));
    expect(msg).toMatch(/yaygın olarak geçiyor/);
    expect(msg).not.toMatch(/Value error/);
  });

  it("422 without field errors keeps the detail", () => {
    expect(describeError(apiError({ status: 422, detail: "Geçersiz IOC." }))).toBe("Geçersiz IOC.");
  });

  it("other errors are unchanged", () => {
    expect(describeError(apiError({ status: 403, detail: "Mevcut parola hatalı." }))).toBe("Mevcut parola hatalı.");
  });
});
