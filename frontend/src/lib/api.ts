/**
 * IOC Enricher backend'i için typed API client.
 *
 * Tasarım notları:
 *  - Browser `fetch` API'sini kullanır; ekstra HTTP dependency içermez.
 *  - Tüm request'ler `AbortController` timeout'u ile sınırlandırılmıştır.
 *  - Non-2xx response'lar mümkünse RFC 7807 problem+json olarak parse edilir
 *    ve typed `ApiError` olarak yeniden fırlatılır. Eğer body HTML/plain text
 *    ise (örn. proxy 502 sayfası), generic ve güvenli bir mesaj döndürülür —
 *    ham response body asla UI'a gösterilmez.
 *
 * Auth:
 *  - Browser tarafında ASLA API-key / admin-key header'ı gönderilmez —
 *    frontend hiçbir zaman API key tutmaz.
 *  - In-memory access token mevcutsa şu şekilde gönderilir:
 *    `Authorization: Bearer <token>`.
 *    Token yalnızca memory içinde tutulur (`auth/tokenStore`) —
 *    localStorage/sessionStorage kullanılmaz.
 *  - 401 durumunda client tek seferlik refresh attempt yapar
 *    (httpOnly refresh cookie kullanılarak) ve orijinal request'i bir kez
 *    yeniden dener. Refresh başarısız olursa session anonymous moda düşer.
 *  - `credentials: "include"` kullanılır; böylece refresh cookie round-trip yapabilir.
 */

import { reportRefusal } from "@/auth/roleEvents";
import { getAccessToken, tryRefreshAccessToken } from "@/auth/tokenStore";
import { apiUrl, config } from "./config";
import { waitText } from "./format";

import type {
  BatchEnrichRequest,
  BatchEnrichResponse,
  CacheStatsDTO,
  EnrichRequest,
  EnrichmentDTO,
  HealthResponse,
  ProblemDetails,
  ProviderStatusResponse,
  ReportResponse,
} from "@/types/api";

export class ApiError extends Error {
  readonly status: number;
  readonly problem: ProblemDetails | null;
  readonly requestId: string | null;

  constructor(message: string, status: number, problem: ProblemDetails | null) {
    super(message);

    this.name = "ApiError";
    this.status = status;
    this.problem = problem;
    this.requestId = problem?.request_id ?? null;
  }
}

/** HTTP status üretmeyen timeout / network hatası. */
export class NetworkError extends Error {
  constructor(message: string) {
    super(message);

    this.name = "NetworkError";
  }
}

function isProblemDetails(value: unknown): value is ProblemDetails {
  return (
    !!value &&
    typeof value === "object" &&
    typeof (value as Record<string, unknown>).title === "string" &&
    typeof (value as Record<string, unknown>).status === "number"
  );
}

function hasJsonBody(response: Response): boolean {
  const contentType = response.headers.get("content-type") ?? "";
  return (
    contentType.includes("application/json") ||
    contentType.includes("application/problem+json")
  );
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  signal?: AbortSignal;
  /** Varsayılan `config.requestTimeoutMs`; analiz istekleri daha uzun süre alır. */
  timeoutMs?: number;
  /** Varsayılan `application/json`. */
  accept?: string;
  /** 401'de oturum yenilenmez (arka plan istekleri oturumu düşürmesin). */
  skipAuthRefresh?: boolean;
}

/** Timeout + abort desteği ile tek bir fiziksel fetch işlemi. */
async function performFetch(
  path: string,
  opts: RequestOptions,
): Promise<Response> {
  const controller = new AbortController();

  const timeout = setTimeout(
    () => controller.abort(),
    opts.timeoutMs ?? config.requestTimeoutMs,
  );

  // Caller kendi signal'ını gönderdiyse bizim controller'ı abort et.
  if (opts.signal) {
    if (opts.signal.aborted) {
      controller.abort();
    } else {
      opts.signal.addEventListener("abort", () => controller.abort());
    }
  }

  const accessToken = getAccessToken();

  try {
    return await fetch(apiUrl(path), {
      method: opts.method ?? "GET",

      // Refresh cookie gönderilsin ki 401 -> refresh cycle çalışabilsin.
      credentials: "include",

      headers: {
        Accept: opts.accept ?? "application/json",

        ...(opts.body !== undefined
          ? { "Content-Type": "application/json" }
          : {}),

        // Sadece Bearer token — browser tarafında API key asla kullanılmaz.
        ...(accessToken
          ? { Authorization: `Bearer ${accessToken}` }
          : {}),
      },

      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,

      signal: controller.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new NetworkError(
        "İstek zaman aşımına uğradı. Backend'in çalıştığını kontrol edin.",
      );
    }

    throw new NetworkError(
      "Backend'e ulaşılamadı. API servisinin çalıştığını kontrol edin.",
    );
  } finally {
    clearTimeout(timeout);
  }
}

/** İsteği gönderir; 401'de bir kez yeniler, 2xx dışı yanıtı `ApiError` yapar. */
async function send(
  path: string,
  opts: RequestOptions,
): Promise<Response> {
  let response = await performFetch(path, opts);

  // Tek seferlik 401 recovery:
  // Token varsa (veya alınabiliyorsa) refresh dene, ardından request'i
  // yalnızca bir kez yeniden gönder.
  // Bu mekanizma sadece jwt auth mode'da anlamlıdır.
  if (response.status === 401 && config.authMode === "jwt" && !opts.skipAuthRefresh) {
    const newToken = await tryRefreshAccessToken();

    if (newToken) {
      response = await performFetch(path, opts);
    }
  }

  if (!response.ok) {
    let problem: ProblemDetails | null = null;

    if (hasJsonBody(response)) {
      try {
        const parsed: unknown = await response.json();

        if (isProblemDetails(parsed)) {
          problem = parsed;
        }
      } catch {
        problem = null;
      }
    }

    if (response.status === 403) reportRefusal(problem?.type);

    // Ham HTML/text response asla UI'a gösterilmez.
    const message =
      problem?.detail ??
      problem?.title ??
      `İstek ${response.status} status kodu ile başarısız oldu.`;

    throw new ApiError(message, response.status, problem);
  }

  return response;
}

async function request<T>(
  path: string,
  opts: RequestOptions = {},
): Promise<T> {
  const response = await send(path, opts);

  if (response.status === 204) {
    return undefined as T;
  }

  if (!hasJsonBody(response)) {
    throw new ApiError(
      "Backend beklenmeyen bir response (JSON olmayan) döndürdü.",
      response.status,
      null,
    );
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError(
      "Backend geçersiz/malformed JSON response döndürdü.",
      response.status,
      null,
    );
  }
}

// ---------------------------------------------------------------------------
// Public API surface
// ---------------------------------------------------------------------------

export function getHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return request<HealthResponse>("/health", { signal });
}

/**
 * Every analysis saves a JSON report: the AI comment is written for that
 * report later, so its `report_id` must belong to the result on the screen.
 */
function withReport<T extends EnrichRequest | BatchEnrichRequest>(payload: T): T {
  return { ...payload, save_report_format: "json" };
}

export function enrichSingle(
  payload: EnrichRequest,
  signal?: AbortSignal,
): Promise<EnrichmentDTO> {
  return request<EnrichmentDTO>("/enrich", {
    method: "POST",
    body: withReport(payload),
    signal,
    timeoutMs: config.enrichTimeoutMs,
  });
}

export function enrichBatch(
  payload: BatchEnrichRequest,
  signal?: AbortSignal,
): Promise<BatchEnrichResponse> {
  return request<BatchEnrichResponse>("/enrich/batch", {
    method: "POST",
    body: withReport(payload),
    signal,
    timeoutMs: config.batchTimeoutMs,
  });
}

export function getProviders(
  signal?: AbortSignal,
): Promise<ProviderStatusResponse> {
  return request<ProviderStatusResponse>("/providers", { signal });
}

export function getCacheStats(signal?: AbortSignal): Promise<CacheStatsDTO> {
  return request<CacheStatsDTO>("/cache", { signal });
}

export interface ClearCacheResponse {
  cleared: boolean;
  removed_entries: number;
  message: string;
}

/** DELETE /cache?confirm=true — admin only; the server enforces the role. */
export function clearCache(): Promise<ClearCacheResponse> {
  return request<ClearCacheResponse>("/cache?confirm=true", { method: "DELETE" });
}

export function getReport(
  reportId: string,
  signal?: AbortSignal,
): Promise<ReportResponse> {
  // ID path-segment olarak encode edilir.
  // Backend ayrıca UUID formatını validate eder,
  // böylece traversal attempt'leri server-side reddedilir.
  return request<ReportResponse>(
    `/reports/${encodeURIComponent(reportId)}`,
    { signal },
  );
}

/**
 * Kimlikli istek yardımcısı (Bearer token + tek seferlik 401 refresh).
 * Uç noktaya özel modüller (ör. `auth/adminUsersApi`) bunu kullanır.
 */
export function apiRequest<T>(
  path: string,
  opts: {
    method?: "GET" | "POST" | "PUT" | "DELETE";
    body?: unknown;
    signal?: AbortSignal;
    skipAuthRefresh?: boolean;
    timeoutMs?: number;
  } = {},
): Promise<T> {
  return request<T>(path, opts);
}

/**
 * Kimlikli dosya indirme (GET): gövde olduğu gibi Blob olarak döner. Beklenen
 * türde olmayan yanıt (ör. proxy'nin HTML sayfası) dosya sayılmaz.
 */
export async function apiDownload(
  path: string,
  mimeType: string,
): Promise<{ blob: Blob; headers: Headers }> {
  const response = await send(path, { accept: `${mimeType}, application/problem+json` });
  if (!(response.headers.get("content-type") ?? "").includes(mimeType)) {
    throw new ApiError("Sunucudan beklenmeyen bir dosya yanıtı alındı.", response.status, null);
  }
  return { blob: await response.blob(), headers: response.headers };
}

/** 429: backend metni İngilizce olabilir; kullanıcıya Türkçe ve bekleme süreli mesaj. */
function rateLimitMessage(err: ApiError): string {
  const seconds = err.problem?.retry_after_seconds;
  const daily = /daily/i.test(err.problem?.detail ?? "");
  const what = daily ? "Günlük IOC analiz kotanız doldu." : "Çok fazla istek gönderildi.";
  return typeof seconds === "number" && seconds > 0
    ? `${what} ${waitText(Math.ceil(seconds))} sonra tekrar deneyin.`
    : `${what} Lütfen biraz bekleyip tekrar deneyin.`;
}

export const LOOKUP_BUSY_MESSAGE = "Bu IOC şu an başka bir istekte sorgulanıyor; birazdan tekrar deneyin.";

/**
 * 429 "busy": the same IOC is being looked up by another request (another
 * tab). Temporary and free. Recognised only by its problem type, never by
 * the detail text.
 */
export function isLookupBusy(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    err.status === 429 &&
    typeof err.problem?.type === "string" &&
    err.problem.type.endsWith("/lookup-busy")
  );
}

/** 422 request-validation: genel mesaj yerine alan bazlı sebepler (Pydantic öneki atılır). */
function validationMessage(err: ApiError): string | null {
  const reasons = (err.problem?.errors ?? [])
    .map((e) => (typeof e.msg === "string" ? e.msg.replace(/^Value error,\s*/i, "").trim() : ""))
    .filter(Boolean);
  if (reasons.length === 0) return null;
  return Array.from(new Set(reasons)).join(" · ").slice(0, 500);
}

/** 403 `provider-key-required` (sıkı mod) için yedek mesaj. */
export const PROVIDER_KEY_REQUIRED_MESSAGE =
  "Analiz için doğrulanmış bir provider API key'i gerekli. API Key'lerim sayfasından key ekleyip doğrulayın.";

/** Sunucu analizi doğrulanmış provider key'i olmadığı için reddetti mi? */
export function isProviderKeyRequired(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    err.status === 403 &&
    typeof err.problem?.type === "string" &&
    err.problem.type.endsWith("/provider-key-required")
  );
}

/** 403 `admin-analysis-not-allowed`: iki yönetici seviyesi de analiz yapmaz. */
const ADMIN_ANALYSIS_MESSAGE = "Yönetici hesapları analiz yapamaz, API key kaydedemez ve doğrulayamaz.";

/** Herhangi bir throw edilen değeri UI için güvenli ve okunabilir mesaja çevirir. */
export function describeError(err: unknown): string {
  if (err instanceof ApiError) {
    if (isProviderKeyRequired(err)) {
      // The backend's detail is fixed Turkish text (and says when a
      // registered account is needed); fall back when it is missing.
      const detail = err.problem?.detail?.trim();
      return detail ? detail : PROVIDER_KEY_REQUIRED_MESSAGE;
    }
    if (err.problem?.type?.endsWith("/admin-analysis-not-allowed")) return ADMIN_ANALYSIS_MESSAGE;
    if (isLookupBusy(err)) return LOOKUP_BUSY_MESSAGE;
    if (err.status === 429) return rateLimitMessage(err);
    if (err.status === 422) return validationMessage(err) ?? err.message;
    return err.message;
  }
  if (err instanceof NetworkError) {
    return err.message;
  }

  if (err instanceof Error) {
    return "Beklenmeyen bir hata oluştu.";
  }

  return "Beklenmeyen bir hata oluştu.";
}