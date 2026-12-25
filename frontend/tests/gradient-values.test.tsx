/**
 * Headline values and meters are coloured by meaning with the theme's
 * gradient utilities (approved mockup v4): the risk score by its level, the
 * AbuseIPDB score by its own 0–100 scale, confidence in neutral indigo.
 * Text and accessible values are unchanged.
 */
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";

import { AbuseConfidenceMeter } from "@/components/report/ProviderMetricCharts";
import { ConfidenceBar } from "@/components/report/RiskExplainers";
import { RiskGauge } from "@/components/risk/RiskGauge";

describe("gradient values", () => {
  it.each([
    ["HIGH", "text-grad-orange"],
    ["CRITICAL", "text-grad-red"],
    ["LOW", "text-grad-green"],
  ])("colours a %s risk score with %s", (level, cls) => {
    render(<RiskGauge score={72} level={level} />);
    expect(screen.getByText("72")).toHaveClass(cls);
  });

  it.each([
    [100, "bar-grad-red"],
    [55, "bar-grad-orange"],
    [20, "bar-grad-yellow"],
    [0, "bar-grad-green"],
  ])("colours an AbuseIPDB score of %s with %s", (score, cls) => {
    render(<AbuseConfidenceMeter summary={{ abuse_confidence_score: score }} />);
    const meter = screen.getByRole("meter", { name: /AbuseIPDB/ });
    expect(meter).toHaveAttribute("aria-valuenow", String(score));
    expect(meter.firstElementChild).toHaveClass(cls);
  });

  it("shows confidence in indigo", () => {
    render(<ConfidenceBar value={0.65} label="Detection confidence" />);
    expect(screen.getByText("65%")).toHaveClass("text-grad-indigo");
    expect(screen.getByRole("progressbar", { name: "Detection confidence" })).toHaveClass("bar-grad-indigo");
  });
});
