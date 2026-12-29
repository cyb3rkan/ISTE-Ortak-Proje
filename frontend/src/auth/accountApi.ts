/**
 * Public hesap uçları: kayıt, e-posta doğrulama, kod yeniden gönderme,
 * parola sıfırlama.
 *
 * Sözleşme: docs/tr/security/accounts-api-contract.md (prefix `/api/v1/auth`).
 *
 * Tasarım notları:
 *  - Bu uçlar kimlik doğrulaması gerektirmez; access token veya CSRF başlığı
 *    gönderilmez. Cookie'ye de ihtiyaç olmadığından `credentials: "omit"`
 *    kullanılır (en az ayrıcalık — refresh cookie bu isteklere eklenmez).
 *  - Her istek `config.requestTimeoutMs` ile sınırlıdır.
 *  - Hatalar RFC 7807 `type` URL'sinin son parçasına (`code`) göre
 *    sınıflandırılır. Kullanıcıya bilinen kodlar için sabit Türkçe mesaj
 *    gösterilir; 5xx yanıtlarının `detail` metni ve ham (JSON olmayan) gövde
 *    asla gösterilmez.
 *  - Başarılı yanıtlarda istemci hiçbir zaman hesabın var olup olmadığını
 *    çıkarmaz; e-posta isteyen uçlar her durumda aynı 202 yanıtını döner.
 */

import { apiUrl, config } from "@/lib/config";
import { waitText } from "@/lib/format";
import type {
  AcceptedResponse,
  EmailDelivery,
  RegisterRequest,
  RegisterResponse,
  RegistrationStatus,
  ResetPasswordRequest,
  VerifyEmailRequest,
} from "./authTypes";

/** Sözleşmedeki hata kodları (`type` URL'sinin son parçası). */
export type AccountErrorCode =
  | "invalid-code"
  | "authentication-required"
  | "email-not-verified"
  | "registration-closed"
  | "http-404"
  | "username-taken"
  | "request-validation"
  | "rate-limit"
  | "authentication-unavailable"
  | "network"
  | "unknown";

const KNOWN_CODES: ReadonlySet<string> = new Set([
  "invalid-code",
  "authentication-required",
  "email-not-verified",
  "registration-closed",
  "http-404",
  "username-taken",
  "request-validation",
  "rate-limit",
  "authentication-unavailable",
]);

export interface FieldError {
  /** Son `loc` parçası, ör. "password". */
  field: string;
  message: string;
}

export class AccountApiError extends Error {
  readonly status: number;
  readonly code: AccountErrorCode;
  readonly retryAfterSeconds: number | null;
  readonly fieldErrors: readonly FieldError[];

  constructor(
    message: string,
    status: number,
    code: AccountErrorCode,
    retryAfterSeconds: number | null = null,
    fieldErrors: readonly FieldError[] = [],
  ) {
    super(message);
    this.name = "AccountApiError";
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
    this.fieldErrors = fieldErrors;
  }
}

/** `https://errors.ioc-enricher.local/<kod>` → `<kod>`; bilinmeyen değer için null. */
export function problemCode(type: unknown): string | null {
  if (typeof type !== "string" || !type) return null;
  const last = type.replace(/\/+$/, "").split("/").pop() ?? "";
  return last || null;
}

const MAX_DETAIL_LENGTH = 300;

/** 5xx, proxy hatası, zaman aşımı veya bağlantı hatası: kullanıcının bilgileriyle ilgisi yoktur. */
export const SERVER_UNREACHABLE_MESSAGE = "Sunucuya şu an ulaşılamıyor, birazdan tekrar deneyin.";
/** Hesap yok, parola yanlış, hesap kapalı: hepsi aynı metni alır (hesap varlığı sızmaz). */
export const WRONG_CREDENTIALS_MESSAGE = "Kullanıcı adı veya parola hatalı.";

export function rateLimitText(retryAfterSeconds: number | null): string {
  return retryAfterSeconds
    ? `Çok fazla deneme yapıldı. ${waitText(retryAfterSeconds)} sonra tekrar deneyin.`
    : "Çok fazla deneme yapıldı. Lütfen biraz bekleyip tekrar deneyin.";
}

export function readRetryAfter(response: Response, body: Record<string, unknown> | null): number | null {
  const header = response.headers.get("retry-after");
  const fromHeader = header !== null ? Number.parseInt(header, 10) : Number.NaN;
  if (Number.isFinite(fromHeader) && fromHeader > 0) return fromHeader;
  const fromBody = body?.retry_after_seconds;
  if (typeof fromBody === "number" && Number.isFinite(fromBody) && fromBody > 0) {
    return Math.ceil(fromBody);
  }
  return null;
}

/** RFC 7807 `errors` listesinden (FastAPI 422) alan bazlı hataları okur. */
export function readFieldErrors(body: Record<string, unknown> | null): FieldError[] {
  const raw = body?.errors;
  if (!Array.isArray(raw)) return [];
  const result: FieldError[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const loc = Array.isArray(rec.loc) ? rec.loc : [];
    const field = String(loc[loc.length - 1] ?? "");
    const message = typeof rec.msg === "string" ? rec.msg.slice(0, MAX_DETAIL_LENGTH) : "";
    if (field && message) result.push({ field, message });
  }
  return result;
}

/** Kod + HTTP durumuna göre kullanıcıya gösterilecek güvenli Türkçe mesaj. */
function messageFor(
  code: AccountErrorCode,
  status: number,
  detail: string | null,
  retryAfterSeconds: number | null,
): string {
  switch (code) {
    case "invalid-code":
      return "Kod geçersiz, süresi dolmuş veya daha önce kullanılmış. Bilgileri kontrol edin ya da yeni bir kod isteyin.";
    case "username-taken":
      return "Bu kullanıcı adı kullanılamıyor. Lütfen başka bir kullanıcı adı seçin.";
    case "email-not-verified":
      return "E-posta adresiniz henüz doğrulanmadı. Giriş yapmadan önce e-postanızı doğrulayın.";
    case "registration-closed":
      return "Yeni hesap kaydı şu anda kapalı.";
    case "authentication-required":
      return WRONG_CREDENTIALS_MESSAGE;
    case "http-404":
      return "Bu hesap işlemi sunucuda şu anda etkin değil (kullanıcı girişi veya kayıt kapalı olabilir).";
    case "request-validation":
      return "Girilen bilgiler sunucu tarafından kabul edilmedi. Alanları kontrol edip tekrar deneyin.";
    case "rate-limit":
      return rateLimitText(retryAfterSeconds);
    case "authentication-unavailable":
    case "network":
      return SERVER_UNREACHABLE_MESSAGE;
    default:
      if (status >= 500) {
        return SERVER_UNREACHABLE_MESSAGE;
      }
      return detail ?? `İstek ${status} durum kodu ile başarısız oldu.`;
  }
}

async function toAccountError(response: Response): Promise<AccountApiError> {
  const contentType = response.headers.get("content-type") ?? "";
  let body: Record<string, unknown> | null = null;
  if (contentType.includes("json")) {
    try {
      const parsed: unknown = await response.json();
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        body = parsed as Record<string, unknown>;
      }
    } catch {
      body = null;
    }
  }

  const rawCode = problemCode(body?.type);
  let code: AccountErrorCode =
    rawCode && KNOWN_CODES.has(rawCode) ? (rawCode as AccountErrorCode) : "unknown";
  // Problem gövdesi olmayan 404/429 (ör. proxy) aynı anlama gelir.
  if (code === "unknown" && response.status === 404) code = "http-404";
  if (code === "unknown" && response.status === 429) code = "rate-limit";

  const detail =
    typeof body?.detail === "string" && body.detail
      ? body.detail.slice(0, MAX_DETAIL_LENGTH)
      : null;
  const retryAfterSeconds = readRetryAfter(response, body);
  return new AccountApiError(
    messageFor(code, response.status, detail, retryAfterSeconds),
    response.status,
    code,
    retryAfterSeconds,
    code === "request-validation" ? readFieldErrors(body) : [],
  );
}

async function accountRequest<T>(
  path: string,
  method: "GET" | "POST",
  body?: unknown,
): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), config.requestTimeoutMs);

  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      method,
      credentials: "omit",
      headers: {
        Accept: "application/json",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
  } catch {
    throw new AccountApiError(messageFor("network", 0, null, null), 0, "network");
  } finally {
    clearTimeout(timeout);
  }

  if (!response.ok) {
    throw await toAccountError(response);
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new AccountApiError(
      "Sunucudan beklenmeyen bir yanıt alındı.",
      response.status,
      "unknown",
    );
  }
}

function normalizeDelivery(value: unknown): EmailDelivery {
  // Bilinmeyen/eksik değerde "gönderildi" iddiasında bulunmamak için en temkinli değer.
  return value === "configured" ? "configured" : "not_configured";
}

/** GET /auth/registration — kayıt ekranının açık olup olmadığını öğrenir. */
export async function fetchRegistrationStatus(): Promise<RegistrationStatus> {
  const result = await accountRequest<Partial<RegistrationStatus>>("/auth/registration", "GET");
  return {
    registration_enabled: result.registration_enabled === true,
    email_delivery: normalizeDelivery(result.email_delivery),
  };
}

/**
 * POST /auth/register — `role` alanı gönderilmez; backend her zaman `user`
 * atar. `requested_role: "analyst"` yalnızca yöneticinin onaylayacağı bir SOC
 * talebidir; başka bir değer asla gönderilmez. Normal Kullanıcı için alan hiç
 * gönderilmez (backend varsayılanı `user`; eski backend'lerle de uyumlu).
 */
export async function registerAccount(payload: RegisterRequest): Promise<RegisterResponse> {
  const body: RegisterRequest = {
    username: payload.username,
    email: payload.email,
    password: payload.password,
    ...(payload.requested_role === "analyst" ? { requested_role: "analyst" as const } : {}),
  };
  const result = await accountRequest<Partial<RegisterResponse>>("/auth/register", "POST", body);
  return {
    status: "verification_pending",
    email_delivery: normalizeDelivery(result.email_delivery),
  };
}

/** POST /auth/verify-email */
export async function verifyEmail(payload: VerifyEmailRequest): Promise<void> {
  await accountRequest<unknown>("/auth/verify-email", "POST", {
    email: payload.email,
    code: payload.code,
  });
}

/** POST /auth/resend-verification — her durumda aynı 202 yanıtı. */
export async function resendVerification(email: string): Promise<AcceptedResponse> {
  const result = await accountRequest<Partial<AcceptedResponse>>(
    "/auth/resend-verification",
    "POST",
    { email },
  );
  return { status: "accepted", email_delivery: normalizeDelivery(result.email_delivery) };
}

/** POST /auth/forgot-password — her durumda aynı 202 yanıtı. */
export async function requestPasswordReset(email: string): Promise<AcceptedResponse> {
  const result = await accountRequest<Partial<AcceptedResponse>>(
    "/auth/forgot-password",
    "POST",
    { email },
  );
  return { status: "accepted", email_delivery: normalizeDelivery(result.email_delivery) };
}

/** POST /auth/reset-password — başarıda hesabın tüm oturumları düşer. */
export async function resetPassword(payload: ResetPasswordRequest): Promise<void> {
  await accountRequest<unknown>("/auth/reset-password", "POST", {
    email: payload.email,
    code: payload.code,
    new_password: payload.new_password,
  });
}

/** Herhangi bir hatayı ekranda gösterilecek güvenli mesaja çevirir. */
export function describeAccountError(err: unknown): string {
  if (err instanceof AccountApiError) return err.message;
  return "Beklenmeyen bir hata oluştu. Lütfen tekrar deneyin.";
}
