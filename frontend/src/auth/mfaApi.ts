/**
 * Two-factor sign-in setup — `/me/mfa` (the signed-in user's own account).
 *
 * SECURITY: the TOTP secret and the recovery codes are shown to the user once
 * and never stored, logged or put in a URL by the client. Codes and the
 * password are sent once in the request body. All checks are server-side.
 */

import { ApiError, NetworkError, apiRequest, describeError } from "@/lib/api";
import { SERVER_UNREACHABLE_MESSAGE, problemCode } from "./accountApi";
import type { MfaProof, MfaSetup, MfaStatus } from "./authTypes";

function isStatus(value: unknown): value is MfaStatus {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.enabled === "boolean" &&
    typeof v.pending === "boolean" &&
    typeof v.recovery_codes_left === "number"
  );
}

/** GET /me/mfa */
export async function getMfaStatus(signal?: AbortSignal): Promise<MfaStatus> {
  const result = await apiRequest<unknown>("/me/mfa", { signal });
  if (!isStatus(result)) {
    throw new ApiError("Sunucudan beklenmeyen bir yanıt alındı.", 200, null);
  }
  return result;
}

/** POST /me/mfa/setup — a new pending secret; proves the current password. */
export async function setupMfa(password: string): Promise<MfaSetup> {
  const result = await apiRequest<unknown>("/me/mfa/setup", { method: "POST", body: { password } });
  const v = (result ?? {}) as Record<string, unknown>;
  if (typeof v.secret !== "string" || typeof v.otpauth_uri !== "string") {
    throw new ApiError("Sunucudan beklenmeyen bir yanıt alındı.", 200, null);
  }
  return { secret: v.secret, otpauth_uri: v.otpauth_uri };
}

/** POST /me/mfa/activate — returns the one-time recovery codes. */
export async function activateMfa(code: string): Promise<string[]> {
  const result = await apiRequest<unknown>("/me/mfa/activate", { method: "POST", body: { code } });
  const codes = (result as { recovery_codes?: unknown } | null)?.recovery_codes;
  if (!Array.isArray(codes) || !codes.every((c) => typeof c === "string")) {
    throw new ApiError("Sunucudan beklenmeyen bir yanıt alındı.", 200, null);
  }
  return codes as string[];
}

/** POST /me/mfa/disable */
export async function disableMfa(password: string, proof: MfaProof): Promise<void> {
  await apiRequest<unknown>("/me/mfa/disable", { method: "POST", body: { password, ...proof } });
}

/** Text for a failed MFA setting; only "mfa-unavailable" explains a 5xx the user can act on. */
export function describeMfaError(err: unknown): string {
  const serverFailed = err instanceof ApiError && err.status >= 500 && problemCode(err.problem?.type) !== "mfa-unavailable";
  return serverFailed || err instanceof NetworkError ? SERVER_UNREACHABLE_MESSAGE : describeError(err);
}

/** True when an API error means "an administrator session needs MFA". */
export function isMfaRequired(err: unknown): boolean {
  return err instanceof ApiError && problemCode(err.problem?.type) === "mfa-required";
}
