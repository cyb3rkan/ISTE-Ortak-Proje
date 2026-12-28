/**
 * Missing provider answers that are completed later
 * (docs/superpowers/specs/2026-12-26-provider-completion-design.md).
 *
 * Pure helpers: how a row reads, the time estimates and how a completion
 * response joins the list. The backend decides what is missing; nothing here
 * changes a score or threshold.
 *
 * VirusTotal is the primary source: without it a low score is not a settled
 * "low risk" (the backend says "no known threat" only with a VirusTotal
 * verdict). A missing extra source (Shodan, CrowdSec…) is only a note.
 */
import { detectIocKind } from "@/lib/iocKind";
import type {
  BatchEnrichResponse,
  CompletionDTO,
  EnrichmentDTO,
  ProviderCompletionDTO,
  ProviderStatusResponse,
} from "@/types/api";

const PRIMARY = new Set(["virustotal"]);

export function isPrimaryProvider(name: string): boolean {
  return PRIMARY.has(name.trim().toLowerCase());
}

/** State of the primary source when it is missing, else null. */
export function primaryMissing(completion: CompletionDTO | null | undefined): "pending" | "failed" | null {
  const entry = completion?.providers?.find((p) => isPrimaryProvider(p.name));
  if (!entry) return null;
  return entry.state === "pending" ? "pending" : "failed";
}

/** The provider's monthly quota may be used up: no error, and nothing to retry this month. */
export function isMonthlyQuota(p: { reason?: string }): boolean {
  return p.reason === "monthly_quota";
}

type MissingProvider = Pick<ProviderCompletionDTO, "name" | "state"> & { reason?: string };

/** "VirusTotal bekleniyor" / "VirusTotal tamamlanamadı" / "CrowdSec aylık kotası dolmuş olabilir". */
export function missingLabel(p: MissingProvider): string {
  if (isMonthlyQuota(p)) return `${p.name} aylık kotası dolmuş olabilir`;
  return `${p.name} ${p.state === "pending" ? "bekleniyor" : "tamamlanamadı"}`;
}

const SHORT_NAMES: Record<string, string> = { virustotal: "VT" };

/** For narrow screens: "VT bekliyor" / "VT eksik". */
export function shortMissingLabel(p: MissingProvider): string {
  const name = SHORT_NAMES[p.name.trim().toLowerCase()] ?? p.name;
  if (isMonthlyQuota(p)) return `${name} aylık kota`;
  return `${name} ${p.state === "pending" ? "bekliyor" : "eksik"}`;
}

const REASONS: Record<string, string> = {
  minute_limit: "dakikalık istek sınırı doldu, sırayla tamamlanacak",
  daily_quota: "günlük kota dolmuş olabilir",
  monthly_quota: "aylık kota dolmuş olabilir",
  temporary_error: "geçici bir hata oluştu, yeniden denenecek",
  attempts_exhausted: "deneme sınırı doldu",
  key_rejected: "API key reddedildi",
  provider_error: "kaynak hata verdi",
};

export function reasonText(reason: string): string {
  return REASONS[reason] ?? reason;
}

/** "deneme sınırı doldu (3/3 deneme)". */
export function providerReason(p: ProviderCompletionDTO): string {
  const tries =
    p.reason === "attempts_exhausted" || p.reason === "temporary_error"
      ? typeof p.attempts === "number" && typeof p.max_attempts === "number" && p.max_attempts > 0
        ? ` (${p.attempts}/${p.max_attempts} deneme)`
        : ""
      : "";
  return `${reasonText(p.reason)}${tries}`;
}

function providerDetail(p: ProviderCompletionDTO): string {
  return isMonthlyQuota(p) ? missingLabel(p) : `${missingLabel(p)}: ${providerReason(p)}`;
}

export type RowCompletionView =
  | { kind: "complete" }
  | {
      /** primary: VirusTotal is missing · minor: only an extra source is. */
      kind: "primary" | "minor";
      state: "pending" | "failed";
      /** Main label of the row ("VirusTotal bekleniyor"). */
      label: string;
      /** The label on a narrow screen ("VT bekliyor"); shown, never read out. */
      shortLabel: string;
      /** One short note per missing provider. */
      notes: string[];
      /** Longer text for a tooltip / screen readers. */
      detail: string;
      dailyQuota: boolean;
      /** Nothing is missing but answers behind a monthly quota. */
      monthlyQuotaOnly: boolean;
      retryable: boolean;
    };

export function rowCompletion(result: Pick<EnrichmentDTO, "completion">): RowCompletionView {
  const c = result.completion;
  const providers = c?.providers ?? [];
  if (!c || providers.length === 0) return { kind: "complete" };
  const primary = providers.find((p) => isPrimaryProvider(p.name));
  const lead = primary ?? providers[0];
  const dailyQuota = providers.some((p) => p.state === "pending" && p.reason === "daily_quota");
  const notRetryable = c.retryable === false && c.state === "pending" ? " Önbellek kapalı; sonradan tamamlanamaz." : "";
  return {
    kind: primary ? "primary" : "minor",
    state: lead.state === "pending" ? "pending" : "failed",
    label: missingLabel(lead),
    shortLabel: shortMissingLabel(lead),
    notes: providers.map(missingLabel),
    detail: `${providers.map(providerDetail).join(" · ")}.${notRetryable}`,
    dailyQuota,
    monthlyQuotaOnly: providers.every(isMonthlyQuota),
    retryable: c.retryable !== false,
  };
}

/** Can a completion request still bring something for this row? */
export function isCompletable(result: Pick<EnrichmentDTO, "completion">): boolean {
  return result.completion?.state === "pending" && result.completion.retryable !== false;
}

export interface ListProgress {
  total: number;
  /** Rows with nothing missing, or only an extra source behind its monthly quota. */
  done: number;
  pending: number;
  failed: number;
  /** Rows (in any state) without an answer because of a monthly quota. */
  monthlyQuota: number;
  /** The part of `monthlyQuota` counted in `done`. */
  doneWithoutQuota: number;
  dailyQuota: number;
  /** Some pending row waits for VirusTotal (its pace sets the remaining time). */
  vtPending: boolean;
  /** Pending rows that cannot be completed (cache off). */
  notRetryable: number;
}

export function listProgress(results: readonly EnrichmentDTO[]): ListProgress {
  const p: ListProgress = { total: results.length, done: 0, pending: 0, failed: 0, monthlyQuota: 0, doneWithoutQuota: 0, dailyQuota: 0, vtPending: false, notRetryable: 0 };
  for (const r of results) {
    const c = r.completion;
    if (c?.providers?.some(isMonthlyQuota)) p.monthlyQuota += 1;
    if (!c || (c.providers ?? []).length === 0) p.done += 1;
    else if (c.providers.every((x) => isMonthlyQuota(x) && !isPrimaryProvider(x.name))) {
      p.done += 1;
      p.doneWithoutQuota += 1;
    }
    else if (c.state === "pending") {
      p.pending += 1;
      if (c.retryable === false) p.notRetryable += 1;
      if (c.providers.some((x) => x.state === "pending" && x.reason === "daily_quota")) p.dailyQuota += 1;
      if (primaryMissing(c) === "pending") p.vtPending = true;
    } else p.failed += 1;
  }
  return p;
}

/** VirusTotal's requests per minute from GET /providers (null when unknown). */
export function vtRequestsPerMinute(status: ProviderStatusResponse | null | undefined): number | null {
  const vt = status?.providers?.find((p) => isPrimaryProvider(p.name));
  const rpm = vt?.requests_per_minute;
  return typeof rpm === "number" && Number.isFinite(rpm) && rpm > 0 ? rpm : null;
}

/** VirusTotal checks everything but e-mail addresses. */
function vtSupported(ioc: string): boolean {
  return detectIocKind(ioc) !== "email";
}

/** Before starting: (ceil(VT IOCs / rpm) - 1) * 60 seconds; 50 IOCs at 4/min → 720. */
export function estimateBatchSeconds(iocs: readonly string[], rpm: number): number {
  const n = iocs.filter(vtSupported).length;
  if (n === 0 || rpm <= 0) return 0;
  return Math.max(0, Math.ceil(n / rpm) - 1) * 60;
}

export interface RemainingInput {
  pending: number;
  /** Seconds until the next request. */
  waitSeconds: number;
  /** IOCs per request (the server's next_batch_size). */
  batchSize: number;
  /** VirusTotal's requests per minute. */
  rpm: number;
  vtPending: boolean;
}

/** Remaining time of the whole list: the wait, then one wave per batch. */
export function remainingSeconds({ pending, waitSeconds, batchSize, rpm, vtPending }: RemainingInput): number {
  if (pending <= 0) return 0;
  const size = Math.max(1, batchSize);
  const wave = vtPending ? Math.max(20, (60 * size) / Math.max(1, rpm)) : 20;
  return Math.max(0, Math.ceil(waitSeconds)) + (Math.ceil(pending / size) - 1) * Math.ceil(wave);
}

/** 712 → "11 dk 52 sn", 720 → "12 dk", 3720 → "1 sa 2 dk". */
export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s >= 3600) {
    const h = Math.floor(s / 3600);
    const m = Math.round((s % 3600) / 60);
    return m > 0 ? `${h} sa ${m} dk` : `${h} sa`;
  }
  if (s >= 60) {
    const m = Math.floor(s / 60);
    const rest = s % 60;
    return rest > 0 ? `${m} dk ${rest} sn` : `${m} dk`;
  }
  return `${s} sn`;
}

/**
 * `busy`: another request (another tab) is looking the IOC up and has no
 * result yet. Temporary and free: the IOC stays pending and is sent again.
 */
export function isBusyError(e: { error_type: string }): boolean {
  return e.error_type === "busy";
}

/** Busy answers in a row after which an IOC waits for a manual retry. */
export const MAX_BUSY_IN_A_ROW = 5;

/**
 * A completion response joins the list: rows are replaced in place (the
 * newest `report_id` wins), an IOC that answered loses its old error, and an
 * IOC that failed in this request keeps its previous row next to the error.
 */
export function mergeCompletion(prev: BatchEnrichResponse, next: BatchEnrichResponse): BatchEnrichResponse {
  const fresh = new Map(next.results.map((r) => [r.ioc, r]));
  const known = new Set(prev.results.map((r) => r.ioc));
  const results = [
    ...prev.results.map((r) => fresh.get(r.ioc) ?? r),
    ...next.results.filter((r) => !known.has(r.ioc)),
  ];
  // A busy IOC brings no news: its row (or absence) stays as it was.
  const newErrors = next.errors.filter((e) => !isBusyError(e));
  const failedNow = new Set(newErrors.map((e) => e.ioc));
  const errors = [...prev.errors.filter((e) => !fresh.has(e.ioc) && !failedNow.has(e.ioc)), ...newErrors];
  return { results, errors, summary: { ...prev.summary, success: results.length, failed: errors.length } };
}
