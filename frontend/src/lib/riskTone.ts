/**
 * Risk level → colour family of gradient values and bars (globals.css
 * `text-grad-*` / `bar-grad-*`): red = critical / malicious, orange = high,
 * yellow = medium / suspicious, green = low / clean, indigo = neutral.
 */
import { normalizeRiskLevel } from "./format";

export type RiskTone = "red" | "orange" | "yellow" | "green" | "indigo";

export function riskTone(level: string | null | undefined): RiskTone {
  switch (normalizeRiskLevel(level)) {
    case "CRITICAL":
      return "red";
    case "HIGH":
      return "orange";
    case "MEDIUM":
      return "yellow";
    case "LOW":
      return "green";
    default:
      return "indigo";
  }
}

export function textGrad(tone: RiskTone): string {
  return `text-grad-${tone}`;
}

export function barGrad(tone: RiskTone): string {
  return `bar-grad-${tone}`;
}

const LABELS: Record<string, string> = {
  CRITICAL: "Kritik risk",
  HIGH: "Yüksek risk",
  MEDIUM: "Orta risk",
  LOW: "Düşük risk",
};

/** Turkish risk-level label for the verdict ("Bilinmiyor" when unknown). */
export function riskLabel(level: string | null | undefined): string {
  return LABELS[normalizeRiskLevel(level)] ?? "Bilinmiyor";
}
