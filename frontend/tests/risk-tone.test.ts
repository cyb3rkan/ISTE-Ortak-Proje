/** Risk level → colour family of the gradient values and bars (design spec). */
import { describe, expect, it } from "vitest";

import { barGrad, riskLabel, riskTone, textGrad } from "@/lib/riskTone";

describe("riskTone", () => {
  it.each([
    ["CRITICAL", "red"],
    ["HIGH", "orange"],
    ["MEDIUM", "yellow"],
    ["LOW", "green"],
    ["low", "green"],
    ["UNKNOWN", "indigo"],
    ["", "indigo"],
    [null, "indigo"],
    [undefined, "indigo"],
  ] as const)("%s → %s", (level, tone) => {
    expect(riskTone(level)).toBe(tone);
  });

  it("names the theme utilities", () => {
    expect(textGrad("orange")).toBe("text-grad-orange");
    expect(barGrad("red")).toBe("bar-grad-red");
  });

  it("labels levels in Turkish", () => {
    expect(riskLabel("CRITICAL")).toBe("Kritik risk");
    expect(riskLabel("HIGH")).toBe("Yüksek risk");
    expect(riskLabel("MEDIUM")).toBe("Orta risk");
    expect(riskLabel("LOW")).toBe("Düşük risk");
    expect(riskLabel("whatever")).toBe("Bilinmiyor");
  });
});
