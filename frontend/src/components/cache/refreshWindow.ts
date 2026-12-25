/**
 * When each IOC this tab analysed will be queried fresh: cache entry written
 * time + TTL. Pure helpers for the Cache page (tested via the page).
 */
import type { LogEntry } from "@/lib/analysisLog";

export const BIN_COUNT = 24;
/** Bars above this are drawn capped (with a break mark) so small hours stay readable. */
export const BAR_CAP = 12;

export interface Pending extends LogEntry {
  /** Hours until the cache entry expires (> 0). */
  remaining: number;
}

/** Entries whose cache entry has not expired yet, nearest first. */
export function pendingRefreshes(entries: readonly LogEntry[], ttlHours: number, now: number): Pending[] {
  return entries
    .map((e) => ({ ...e, remaining: (e.writtenAt + ttlHours * 3_600_000 - now) / 3_600_000 }))
    .filter((e) => e.remaining > 0 && e.remaining <= ttlHours)
    .sort((a, b) => a.remaining - b.remaining);
}

/** Count per bin; the window (TTL) is split into BIN_COUNT equal bins. */
export function refreshBins(pending: readonly Pending[], ttlHours: number): number[] {
  const bins = new Array<number>(BIN_COUNT).fill(0);
  const width = ttlHours / BIN_COUNT;
  for (const p of pending) bins[Math.min(BIN_COUNT - 1, Math.floor(p.remaining / width))] += 1;
  return bins;
}

/** "45 dk", "3 sa 05 dk". */
export function formatRemaining(hours: number): string {
  const minutes = Math.max(1, Math.round(hours * 60));
  if (minutes < 60) return `${minutes} dk`;
  return `${Math.floor(minutes / 60)} sa ${String(minutes % 60).padStart(2, "0")} dk`;
}

/** "3 sa önce" for a past epoch. */
export function formatAgo(at: number, now: number): string {
  const minutes = Math.max(0, Math.floor((now - at) / 60_000));
  if (minutes < 1) return "az önce";
  if (minutes < 60) return `${minutes} dk önce`;
  return `${Math.floor(minutes / 60)} sa önce`;
}
