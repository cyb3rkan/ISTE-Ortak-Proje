/**
 * Low-level auth endpoint calls.
 *
 * These are deliberately separate from `lib/api.ts`:
 *  - They must run *before* an access token exists (login) or *without* one
 *    (refresh), so they cannot depend on the token-injecting client.
 *  - `credentials: "include"` is required so the browser sends/receives the
 *    httpOnly refresh cookie.
 *  - refresh/logout send the CSRF token (read from the readable CSRF cookie)
 *    in the `X-CSRF-Token` header — the double-submit-cookie pattern.
 *
 * No token is ever persisted here; the caller keeps the access token in
 * memory only.
 */

import { apiUrl } from "@/lib/config";
import { problemCode, readFieldErrors } from "./accountApi";
import type { FieldError } from "./accountApi";
import type { AuthUser, LoginRequest, MfaProof, TokenResponse } from "./authTypes";

/** Name of the readable CSRF cookie the backend sets on login. */
const CSRF_COOKIE_NAME = "ioc_csrf_token";

export class AuthApiError extends Error {
  readonly status: number;
  /** RFC 7807 `type` code (e.g. "email-not-verified"), or null when absent. */
  readonly code: string | null;
  /** Fields a 422 `request-validation` names (last `loc` part); empty otherwise. */
  readonly fieldErrors: readonly FieldError[];
  constructor(
    message: string,
    status: number,
    code: string | null = null,
    fieldErrors: readonly FieldError[] = [],
  ) {
    super(message);
    this.name = "AuthApiError";
    this.status = status;
    this.code = code;
    this.fieldErrors = fieldErrors;
  }
}

/**
 * The password was right but the account has a second factor: `login` did
 * not sign in. Carries the short-lived token for `POST /auth/login/mfa`
 * (kept in memory only, like the access token).
 */
export class MfaChallenge extends Error {
  readonly mfaToken: string;
  readonly expiresIn: number;
  constructor(mfaToken: string, expiresIn: number) {
    super("A second factor is required.");
    this.name = "MfaChallenge";
    this.mfaToken = mfaToken;
    this.expiresIn = expiresIn;
  }
}

function asMfaChallenge(body: unknown): MfaChallenge | null {
  if (!body || typeof body !== "object") return null;
  const rec = body as Record<string, unknown>;
  if (rec.mfa_required !== true || typeof rec.mfa_token !== "string" || !rec.mfa_token) {
    return null;
  }
  return new MfaChallenge(rec.mfa_token, typeof rec.expires_in === "number" ? rec.expires_in : 300);
}

/** Read the (non-httpOnly) CSRF cookie. Returns null when absent. */
export function readCsrfToken(): string | null {
  const match = document.cookie
    .split(";")
    .map((c) => c.trim())
    .find((c) => c.startsWith(`${CSRF_COOKIE_NAME}=`));
  if (!match) return null;
  const value = match.slice(CSRF_COOKIE_NAME.length + 1);
  return value || null;
}

async function parseJsonOrThrow(
  response: Response,
  fallbackMessage: string,
): Promise<TokenResponse> {
  const contentType = response.headers.get("content-type") ?? "";
  const isJson =
    contentType.includes("application/json") ||
    contentType.includes("application/problem+json");

  if (!response.ok) {
    let detail = fallbackMessage;
    let code: string | null = null;
    let fieldErrors: FieldError[] = [];
    if (isJson) {
      try {
        const body: unknown = await response.json();
        if (body && typeof body === "object") {
          const rec = body as Record<string, unknown>;
          if (typeof rec.detail === "string") detail = rec.detail;
          code = problemCode(rec.type);
          if (code === "request-validation") fieldErrors = readFieldErrors(rec);
        }
      } catch {
        /* keep fallback */
      }
    }
    throw new AuthApiError(detail, response.status, code, fieldErrors);
  }

  if (!isJson) {
    throw new AuthApiError("Unexpected response from the server.", response.status);
  }
  return (await response.json()) as TokenResponse;
}

/**
 * POST /auth/login — returns the access token; sets cookies as a side effect.
 * Throws `MfaChallenge` when the account needs a second factor.
 */
export async function loginRequest(
  credentials: LoginRequest,
): Promise<TokenResponse> {
  const response = await fetch(apiUrl("/auth/login"), {
    method: "POST",
    credentials: "include",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(credentials),
  });
  const body = await parseJsonOrThrow(response, "Invalid username or password.");
  const challenge = asMfaChallenge(body);
  if (challenge) throw challenge;
  return body;
}

/** POST /auth/login/mfa — second step; sets the session cookies on success. */
export async function mfaLoginRequest(mfaToken: string, proof: MfaProof): Promise<TokenResponse> {
  const response = await fetch(apiUrl("/auth/login/mfa"), {
    method: "POST",
    credentials: "include",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ mfa_token: mfaToken, ...proof }),
  });
  return parseJsonOrThrow(response, "Doğrulama kodu geçersiz.");
}

/**
 * POST /auth/refresh — uses the refresh cookie + CSRF header.
 *
 * `keepalive` lets the request finish even if the page is unloaded mid-flight
 * (reload / navigation). Refresh tokens are single-use: without it the server
 * would rotate the token while the browser discarded the response and its
 * new cookie, logging the user out. Call via tokenStore (coordinated).
 */
export async function refreshRequest(): Promise<TokenResponse> {
  const csrf = readCsrfToken();
  const response = await fetch(apiUrl("/auth/refresh"), {
    method: "POST",
    credentials: "include",
    keepalive: true,
    headers: {
      Accept: "application/json",
      ...(csrf ? { "X-CSRF-Token": csrf } : {}),
    },
  });
  return parseJsonOrThrow(response, "Session expired. Please sign in again.");
}

/**
 * GET /auth/me — returns the current user for a given access token.
 * Used to hydrate user state after a silent refresh on page load.
 */
export async function fetchMe(accessToken: string): Promise<AuthUser> {
  const response = await fetch(apiUrl("/auth/me"), {
    method: "GET",
    credentials: "include",
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${accessToken}`,
    },
  });
  if (!response.ok) {
    throw new AuthApiError("Could not load the current user.", response.status);
  }
  return (await response.json()) as AuthUser;
}

/**
 * POST /auth/logout — clears cookies and revokes the refresh token, plus the
 * access token when one is given (it would otherwise stay valid until expiry).
 */
export async function logoutRequest(accessToken: string | null = null): Promise<void> {
  const csrf = readCsrfToken();
  try {
    await fetch(apiUrl("/auth/logout"), {
      method: "POST",
      credentials: "include",
      headers: {
        Accept: "application/json",
        ...(csrf ? { "X-CSRF-Token": csrf } : {}),
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      },
    });
  } catch {
    // Logout is best-effort on the client; the local state is cleared either
    // way by the caller.
  }
}
