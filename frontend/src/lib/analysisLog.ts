/**
 * Tab-scoped analysis log behind the Cache page.
 *
 * Records, per IOC, whether the result came from the cache and when that
 * cache entry was written (`meta.timestamp`), so the page can show the
 * user's cache hit rate, the provider queries it saved, and when each IOC
 * will be queried fresh (written + TTL). Batch analyses share a run id.
 *
 * Privacy: sessionStorage only (this tab), per-user key, never sent anywhere,
 * cleared on logout / session loss (AuthProvider). Stored data is untrusted
 * and re-validated on every read. Capped at MAX_LOG_ENTRIES IOCs.
 */
import { parseTimestamp } from "@/components/report/reportLanguage";
import type { EnrichmentDTO } from "@/types/api";
import { verdictLevel } from "@/lib/verdict";

export const MAX_LOG_ENTRIES = 1000;
const PREFIX = "ioc-enricher:analysis-log:v1:";
const MAX_IOC_LEN = 2048;

export interface LogEntry {
  ioc: string;
  fromCache: boolean;
  /** When the cache entry was written (epoch ms). */
  writtenAt: number;
  level: string;
  /** Batch run the IOC came from, or null for a single analysis. */
  runId: string | null;
  runAt: number | null;
}

export interface AnalysisLog {
  counts: { analyses: number; hits: number; saved: number };
  entries: LogEntry[];
}

export interface BatchRun {
  id: string;
  /** When the batch was started (epoch ms). */
  at: number;
}

const EMPTY: AnalysisLog = { counts: { analyses: 0, hits: 0, saved: 0 }, entries: [] };

export function analysisLogKey(username: string): string {
  return `${PREFIX}${username}`;
}

function storage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.sessionStorage;
  } catch {
    return null;
  }
}

const count = (v: unknown): number => (typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : 0);
const finite = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

function isEntry(v: unknown): v is LogEntry {
  if (typeof v !== "object" || v === null) return false;
  const e = v as Record<string, unknown>;
  return (
    typeof e.ioc === "string" && e.ioc.length > 0 && e.ioc.length <= MAX_IOC_LEN &&
    typeof e.fromCache === "boolean" && finite(e.writtenAt) &&
    typeof e.level === "string" && e.level.length <= 16 &&
    (e.runId === null || (typeof e.runId === "string" && e.runId.length <= 64)) &&
    (e.runAt === null || finite(e.runAt))
  );
}

export function readAnalysisLog(username: string): AnalysisLog {
  const raw = storage()?.getItem(analysisLogKey(username));
  if (!raw) return { counts: { ...EMPTY.counts }, entries: [] };
  try {
    const parsed = JSON.parse(raw) as { counts?: Record<string, unknown>; entries?: unknown };
    const c = parsed?.counts ?? {};
    return {
      counts: { analyses: count(c.analyses), hits: count(c.hits), saved: count(c.saved) },
      entries: Array.isArray(parsed?.entries) ? parsed.entries.filter(isEntry).slice(-MAX_LOG_ENTRIES) : [],
    };
  } catch {
    return { counts: { ...EMPTY.counts }, entries: [] };
  }
}

function writtenAt(dto: EnrichmentDTO): number {
  // Naive server timestamps are UTC (see parseTimestamp).
  const t = typeof dto.meta?.timestamp === "string" ? parseTimestamp(dto.meta.timestamp) : null;
  return t ?? Date.now();
}

/** Record results (one analysis, or one batch run). Returns the new log. */
export function logAnalyses(username: string, results: readonly EnrichmentDTO[], run: BatchRun | null = null): AnalysisLog {
  const log = readAnalysisLog(username);
  const byIoc = new Map(log.entries.map((e) => [e.ioc, e]));
  for (const dto of results) {
    const fromCache = dto.meta?.from_cache === true;
    log.counts.analyses += 1;
    if (fromCache) {
      log.counts.hits += 1;
      // A cache hit spares the provider queries the original analysis made.
      log.counts.saved += dto.providers.length;
    }
    byIoc.delete(dto.ioc); // re-insert so the latest analysis is last (newest)
    byIoc.set(dto.ioc, {
      ioc: dto.ioc,
      fromCache,
      writtenAt: writtenAt(dto),
      level: verdictLevel(dto.risk, dto.completion),
      runId: run?.id ?? null,
      runAt: run?.at ?? null,
    });
  }
  const next: AnalysisLog = { counts: log.counts, entries: [...byIoc.values()].slice(-MAX_LOG_ENTRIES) };
  try {
    storage()?.setItem(analysisLogKey(username), JSON.stringify(next));
  } catch {
    // quota / storage disabled: the Cache page simply shows less
  }
  return next;
}

/** After the server cache was cleared: no logged entry is cached any more (counts stay). */
export function forgetCachedEntries(username: string): AnalysisLog {
  const next: AnalysisLog = { counts: readAnalysisLog(username).counts, entries: [] };
  try {
    storage()?.setItem(analysisLogKey(username), JSON.stringify(next));
  } catch {
    // storage disabled
  }
  return next;
}

/** Logout / session loss: forget every user's log in this tab. */
export function clearAllAnalysisLogs(): void {
  const s = storage();
  if (!s) return;
  const keys: string[] = [];
  for (let i = 0; i < s.length; i++) {
    const key = s.key(i);
    if (key?.startsWith(PREFIX)) keys.push(key);
  }
  keys.forEach((key) => s.removeItem(key));
}
