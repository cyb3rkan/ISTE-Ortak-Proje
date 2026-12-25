/**
 * Provider coefficients of the overall risk score — the single frontend source.
 *
 * SOURCE (verified 2026-11-10): backend `ioc_enricher/core/scoring.py`, the
 * per-provider scoring envelope (fixed maximum points, hand-set, total 100;
 * there is no regression model today). When a regression analysis produces
 * new coefficients, the backend scoring must change first; then update these
 * numbers and the donut / cards follow. This file never changes the score.
 */
import type { ProviderId } from "@/lib/providerCatalog";

export const PROVIDER_WEIGHTS: Readonly<Record<ProviderId, number>> = Object.freeze({
  virustotal: 35,
  abuseipdb: 25,
  otx: 15,
  shodan: 10,
  greynoise: 10,
  zerobounce: 5,
});

/**
 * Chart order and colours. Fixed categorical order (never re-ordered by value
 * or by a filter); palette validated on the dark surface #14142c — lightness,
 * chroma, CVD separation, normal-vision floor and 3:1 contrast all pass.
 */
export const WEIGHT_SERIES: ReadonlyArray<{ id: ProviderId; color: string }> = Object.freeze([
  { id: "virustotal", color: "#3987e5" },
  { id: "abuseipdb", color: "#d95926" },
  { id: "otx", color: "#199e70" },
  { id: "shodan", color: "#c98500" },
  { id: "greynoise", color: "#d55181" },
  { id: "zerobounce", color: "#008300" },
]);

export function weightColor(id: ProviderId): string {
  return WEIGHT_SERIES.find((s) => s.id === id)?.color ?? "#94a3b8";
}
