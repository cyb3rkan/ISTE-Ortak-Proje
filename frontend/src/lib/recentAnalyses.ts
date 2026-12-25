/**
 * "Son analizlerim" — the last analyses of this browser tab.
 *
 * Privacy: kept only in sessionStorage (this tab; gone when it closes), under
 * a per-user key, never sent anywhere, and cleared on logout / session loss
 * (AuthProvider). Stored data is untrusted: every entry is re-validated.
 */
export const MAX_RECENT = 8;
const PREFIX = "ioc-enricher:recent:v1:";
const MAX_IOC_LEN = 2048;
const LEVELS: ReadonlySet<string> = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);

export interface RecentAnalysis {
  ioc: string;
  iocType: string;
  /** LOW | MEDIUM | HIGH | CRITICAL (other values are not stored). */
  level: string;
  score: number;
  /** Epoch milliseconds. */
  at: number;
}

export function recentStorageKey(username: string): string {
  return `${PREFIX}${username}`;
}

function isRecent(value: unknown): value is RecentAnalysis {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.ioc === "string" &&
    v.ioc.length > 0 &&
    v.ioc.length <= MAX_IOC_LEN &&
    typeof v.iocType === "string" &&
    v.iocType.length <= 16 &&
    typeof v.level === "string" &&
    LEVELS.has(v.level) &&
    typeof v.score === "number" &&
    Number.isFinite(v.score) &&
    typeof v.at === "number" &&
    Number.isFinite(v.at)
  );
}

function storage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.sessionStorage;
  } catch {
    return null; // storage disabled by the browser
  }
}

export function readRecent(username: string): RecentAnalysis[] {
  const raw = storage()?.getItem(recentStorageKey(username));
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter(isRecent).slice(0, MAX_RECENT) : [];
  } catch {
    return [];
  }
}

export function pushRecent(username: string, entry: RecentAnalysis): RecentAnalysis[] {
  if (!isRecent(entry)) return readRecent(username); // e.g. an UNKNOWN level
  const next = [entry, ...readRecent(username).filter((e) => e.ioc !== entry.ioc)].slice(0, MAX_RECENT);
  try {
    storage()?.setItem(recentStorageKey(username), JSON.stringify(next));
  } catch {
    // quota exceeded / storage disabled: the list is a convenience only
  }
  return next;
}

export function clearRecent(username: string): void {
  storage()?.removeItem(recentStorageKey(username));
}

/** Logout / session loss: forget every user's list in this tab. */
export function clearAllRecent(): void {
  const s = storage();
  if (!s) return;
  const keys: string[] = [];
  for (let i = 0; i < s.length; i++) {
    const key = s.key(i);
    if (key?.startsWith(PREFIX)) keys.push(key);
  }
  keys.forEach((key) => s.removeItem(key));
}
