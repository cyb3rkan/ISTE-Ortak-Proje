/**
 * Yapay zekâ yorumu uçları. Sözleşme: docs/tr/security/accounts-api-contract.md
 * ("Yapay zekâ yorumu", "GET /admin/ai"). Yorum için `/enrich` çağrılmaz.
 */
import { asAiAnalysis } from "@/components/report/enrichmentShape";
import { ApiError, apiRequest } from "@/lib/api";
import { config } from "@/lib/config";
import type { AIAnalysisDTO } from "@/types/api";

export interface AiQuota {
  limit: number;
  used: number;
  remaining: number;
  resets_at: string;
}

export interface AiQuotaStatus {
  /** The AI layer can be asked at all (key, server setting and the panel's switch). */
  available: boolean;
  quota: AiQuota;
}

export interface AiComment {
  report_id: string;
  ai_analysis: AIAnalysisDTO;
  reused: boolean;
  /** False: written, but it could not be stored in the report. */
  saved: boolean;
  quota: AiQuota | null;
}

export const AI_CALL_RESULTS = ["ok", "rate_limited", "key_rejected", "unreachable", "bad_answer"] as const;
export type AiCallResult = (typeof AI_CALL_RESULTS)[number];

/** GET /admin/ai — carries no part of the key. */
export interface AiAdminStatus {
  key_configured: boolean;
  enabled: boolean;
  available: boolean;
  model: string;
  last_call: { result: AiCallResult | string; at: string } | null;
  today: { comments: number; prompt_tokens: number; completion_tokens: number; total_tokens: number };
  limits: { user_daily: number; server_daily: number };
  resets_at: string;
}

export interface AiSettingsInput {
  enabled?: boolean;
  user_daily_limit?: number;
  server_daily_limit?: number;
}

type Rec = Record<string, unknown>;
const record = (value: unknown): Rec => (value && typeof value === "object" ? (value as Rec) : {});
const numbers = (value: Rec, keys: readonly string[]): boolean =>
  keys.every((k) => typeof value[k] === "number" && Number.isFinite(value[k]));

function unexpected(what: string): ApiError {
  return new ApiError(`Sunucudan beklenmeyen bir ${what} yanıtı alındı.`, 200, null);
}

/** Quota of an answer or a problem body; null when absent or malformed. */
export function readAiQuota(value: unknown): AiQuota | null {
  const v = record(value);
  if (!numbers(v, ["limit", "used", "remaining"]) || typeof v.resets_at !== "string") return null;
  return { limit: v.limit as number, used: v.used as number, remaining: v.remaining as number, resets_at: v.resets_at };
}

/** GET /me/ai-quota — a background read: it never renews or ends the session. */
export async function getAiQuota(signal?: AbortSignal): Promise<AiQuotaStatus> {
  const body = record(await apiRequest<unknown>("/me/ai-quota", { signal, skipAuthRefresh: true }));
  const quota = readAiQuota(body.quota);
  if (typeof body.available !== "boolean" || !quota) throw unexpected("yorum hakkı");
  return { available: body.available, quota };
}

/** POST /reports/{id}/ai-comment — the server may wait for a running call, hence the longer timeout. */
export async function requestAiComment(reportId: string): Promise<AiComment> {
  const body = record(
    await apiRequest<unknown>(`/reports/${encodeURIComponent(reportId)}/ai-comment`, {
      method: "POST",
      timeoutMs: config.aiCommentTimeoutMs,
    }),
  );
  const analysis = asAiAnalysis(body.ai_analysis);
  if (!analysis || typeof body.saved !== "boolean") throw unexpected("yapay zekâ yorumu");
  return {
    report_id: typeof body.report_id === "string" ? body.report_id : reportId,
    ai_analysis: analysis,
    reused: body.reused === true,
    saved: body.saved,
    quota: readAiQuota(body.quota),
  };
}

function readAdminStatus(value: unknown): AiAdminStatus {
  const v = record(value);
  const last = record(v.last_call);
  if (
    typeof v.key_configured !== "boolean" ||
    typeof v.enabled !== "boolean" ||
    typeof v.available !== "boolean" ||
    typeof v.model !== "string" ||
    typeof v.resets_at !== "string" ||
    !(v.last_call === null || (typeof last.result === "string" && typeof last.at === "string")) ||
    !numbers(record(v.today), ["comments", "prompt_tokens", "completion_tokens", "total_tokens"]) ||
    !numbers(record(v.limits), ["user_daily", "server_daily"])
  ) {
    throw unexpected("yapay zekâ durumu");
  }
  return value as AiAdminStatus;
}

/** GET /admin/ai */
export async function getAiAdminStatus(signal?: AbortSignal): Promise<AiAdminStatus> {
  return readAdminStatus(await apiRequest<unknown>("/admin/ai", { signal }));
}

/** PUT /admin/settings/ai — fields that are not sent stay as they are. */
export async function updateAiSettings(input: AiSettingsInput): Promise<AiAdminStatus> {
  return readAdminStatus(await apiRequest<unknown>("/admin/settings/ai", { method: "PUT", body: input }));
}
