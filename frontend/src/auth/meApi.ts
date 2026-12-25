/**
 * Self-service account endpoints (`/api/v1/me`), registered accounts only.
 *
 * SECURITY: passwords and codes are sent once in the request body and never
 * stored, logged or put in a URL. The new access token returned by a password
 * change replaces the in-memory one; the refresh cookie is rotated by the
 * server (`credentials: "include"` in `apiRequest`).
 */

import { ApiError, apiRequest } from "@/lib/api";
import type { TokenResponse } from "./authTypes";

export function changePassword(currentPassword: string, newPassword: string): Promise<TokenResponse> {
  return apiRequest<TokenResponse>("/me/password", {
    method: "POST",
    body: { current_password: currentPassword, new_password: newPassword },
  });
}

/** 202 in every case (the new address may belong to another account). */
export async function requestEmailChange(newEmail: string, currentPassword: string): Promise<void> {
  await apiRequest<unknown>("/me/email", {
    method: "POST",
    body: { new_email: newEmail, current_password: currentPassword },
  });
}

export async function confirmEmailChange(code: string): Promise<void> {
  await apiRequest<unknown>("/me/email/confirm", { method: "POST", body: { code } });
}

export interface RoleRequestStatus {
  role: string;
  requested_role: string;
}

/** POST /me/role-request — asks for the SOC role; an administrator decides. */
export async function requestSocRole(): Promise<RoleRequestStatus> {
  const result = await apiRequest<unknown>("/me/role-request", { method: "POST", body: { role: "analyst" } });
  const v = (result ?? {}) as Record<string, unknown>;
  if (typeof v.role !== "string" || typeof v.requested_role !== "string") {
    throw new ApiError("Sunucudan beklenmeyen bir rol talebi yanıtı alındı.", 200, null);
  }
  return { role: v.role, requested_role: v.requested_role };
}

/** Signs out every device, this one included. */
export async function revokeAllSessions(): Promise<void> {
  await apiRequest<unknown>("/me/sessions/revoke", { method: "POST" });
}

export async function deleteOwnAccount(currentPassword: string): Promise<void> {
  await apiRequest<unknown>("/me", { method: "DELETE", body: { current_password: currentPassword } });
}
