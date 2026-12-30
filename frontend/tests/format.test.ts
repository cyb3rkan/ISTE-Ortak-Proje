import { describe, expect, it } from "vitest";
import { formatNumber } from "@/lib/format";

describe("formatNumber", () => {
  // Fails on a machine whose own language is not Turkish (CI, an English
  // browser) when the locale is left to the environment.
  it("uses Turkish separators whatever the environment's language is", () => {
    expect(formatNumber(1284)).toBe("1.284");
    expect(formatNumber(12500)).toBe("12.500");
    expect(formatNumber(1.5)).toBe("1,5");
  });

  it("shows a dash for a missing value, not for zero", () => {
    expect([formatNumber(null), formatNumber(undefined), formatNumber(0)]).toEqual(["—", "—", "0"]);
  });
});
