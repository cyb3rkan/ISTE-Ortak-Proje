/** Long waits read as hours, not "1440 dakika". */
import { describe, expect, it } from "vitest";

import { ApiError, describeError } from "@/lib/api";

function quota(seconds: number): string {
  return describeError(new ApiError("x", 429, {
    type: "https://errors.ioc-enricher.local/rate-limit", title: "x", status: 429,
    detail: "Daily IOC quota exceeded. Try again later.", retry_after_seconds: seconds,
  }));
}

describe("wait text", () => {
  it("a day reads as 24 saat", () => expect(quota(86_400)).toMatch(/24 saat sonra/));
  it("3 hours reads as about 3 saat", () => expect(quota(3 * 3600)).toMatch(/3 saat sonra/));
  it("90 minutes stays in minutes", () => expect(quota(90 * 60)).toMatch(/90 dakika sonra/));
  it("seconds stay seconds", () => expect(quota(42)).toMatch(/42 saniye sonra/));
  it("never shows a huge minute count", () => expect(quota(86_400)).not.toMatch(/1440 dakika/));
});
