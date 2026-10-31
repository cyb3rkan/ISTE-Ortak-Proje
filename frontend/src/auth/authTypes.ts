/**
 * Types for the browser auth layer.
 *
 * Mirrors the backend `/auth/*` DTOs (see web/api/routers/auth.py).
 */

// NOTE: also imported by the `/demo` prototype; the real app keeps
// `AuthUser.role` a plain string (backend roles: user, analyst, admin).
export type UserRole = "admin" | "analyst";

/**
 * `UserInfo` from the backend. `email` / `email_verified` are additive fields
 * (see docs/tr/security/accounts-api-contract.md): present for registered
 * accounts, omitted entirely for the env-based bootstrap admin.
 */
export interface AuthUser {
  username: string;
  role: string;
  email?: string;
  email_verified?: boolean;
  /** Pending SOC request ("analyst"); grants nothing until an admin approves. */
  role_request?: string;
}

/** Body of POST /auth/login and /auth/refresh. */
export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: AuthUser;
}

export interface LoginRequest {
  username: string;
  password: string;
}

/**
 * The in-memory auth state.
 *
 * SECURITY: `accessToken` is held in React state / a module variable only.
 * It is NEVER written to localStorage or sessionStorage. The refresh token
 * lives exclusively in an httpOnly cookie the JS cannot read.
 */
export interface AuthState {
  status: "unknown" | "anonymous" | "authenticated";
  user: AuthUser | null;
}

export interface AuthContextValue extends AuthState {
  login: (credentials: LoginRequest) => Promise<void>;
  logout: () => Promise<void>;
  /** Returns the current in-memory access token, or null. */
  getAccessToken: () => string | null;
}

// ---------------------------------------------------------------------------
// Account flows (docs/tr/security/accounts-api-contract.md)
// ---------------------------------------------------------------------------

/** Whether the backend can actually e-mail codes. "not_configured" means no code was sent. */
export type EmailDelivery = "configured" | "not_configured";

/** GET /auth/registration */
export interface RegistrationStatus {
  registration_enabled: boolean;
  email_delivery: EmailDelivery;
}

/**
 * What a registrant may ask for. "analyst" (SOC Ekip Üyesi) is only a
 * request for an administrator; the account always starts as `user`.
 * "admin" can never be requested.
 */
export type RequestedRole = "user" | "analyst";

/** POST /auth/register — no `role` field: the backend always assigns `user`. */
export interface RegisterRequest {
  username: string;
  email: string;
  password: string;
  requested_role?: RequestedRole;
}

/** `AdminUser` from GET/POST /admin/users (admin only). */
export interface AdminUser {
  id: number;
  username: string;
  email: string;
  role: string;
  email_verified: boolean;
  is_active: boolean;
  requested_role: string | null;
  created_at: string;
}

export type AssignableRole = "user" | "analyst" | "admin";

/** 202 body of POST /auth/register. */
export interface RegisterResponse {
  status: "verification_pending";
  email_delivery: EmailDelivery;
}

/** 202 body of POST /auth/resend-verification and /auth/forgot-password. */
export interface AcceptedResponse {
  status: "accepted";
  email_delivery: EmailDelivery;
}

export interface VerifyEmailRequest {
  email: string;
  code: string;
}

export interface ResetPasswordRequest {
  email: string;
  code: string;
  new_password: string;
}
