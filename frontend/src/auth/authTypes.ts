/**
 * Types for the browser auth layer.
 *
 * Mirrors the backend `/auth/*` DTOs (see web/api/routers/auth.py).
 */

/**
 * `UserInfo` from the backend. `email` / `email_verified` are additive fields
 * (see docs/tr/security/accounts-api-contract.md): present for registered
 * accounts, omitted entirely for the env-based bootstrap admin.
 */
export interface AuthUser {
  username: string;
  role: string;
  /**
   * "system" | "manager"; only on `admin` sessions. Read it through
   * `adminLevel()`, which treats a missing or unknown value as "manager".
   */
  admin_level?: string;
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

/** Second step of a two-factor sign-in: a TOTP code or a recovery code. */
export type MfaProof = { code: string } | { recovery_code: string };

/** POST /auth/login when the account has a second factor: no session yet. */
export interface MfaChallengeResponse {
  mfa_required: true;
  mfa_token: string;
  expires_in: number;
}

export interface AuthContextValue extends AuthState {
  /** Throws `MfaChallenge` (authApi) when a second factor is needed. */
  login: (credentials: LoginRequest) => Promise<void>;
  /** Completes a two-factor sign-in started by `login`. */
  completeMfaLogin?: (mfaToken: string, proof: MfaProof) => Promise<void>;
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
  /** True only once MFA setup is complete. Absent on older backends. */
  mfa_enabled?: boolean;
  /** Last completed sign-in ("YYYY-MM-DDTHH:MM:SSZ"); null = never. Absent on older backends. */
  last_login_at?: string | null;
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

// ---------------------------------------------------------------------------
// Two-factor sign-in and the admin audit log
// ---------------------------------------------------------------------------

/** GET /me/mfa */
export interface MfaStatus {
  enabled: boolean;
  pending: boolean;
  recovery_codes_left: number;
}

/** POST /me/mfa/setup — shown once; never stored by the client. */
export interface MfaSetup {
  secret: string;
  otpauth_uri: string;
}

/** One row of GET /admin/audit. */
export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  actor_account_id: number | null;
  target_id: number | null;
  action: string;
  detail: string | null;
  /** Name written at event time, else the current account's; null when unknown. Absent on older backends. */
  target_username?: string | null;
  /** Whether the target account still exists (false when target_id is null). */
  target_exists?: boolean;
}

/** Server-side filters of GET /admin/audit (all optional). */
export interface AuditQuery {
  limit: number;
  offset: number;
  actions?: readonly string[];
  /** target_id = X OR actor_account_id = X. */
  accountId?: number;
  /** UTC ISO-8601 with Z, inclusive. */
  since?: string;
  /** UTC ISO-8601 with Z, exclusive. */
  until?: string;
}

export interface AuditPage {
  entries: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
}

/** Server-side filters shared by the audit list and its CSV export. */
export type AuditFilterQuery = Omit<AuditQuery, "limit" | "offset">;

/** POST /admin/users/{id}/mfa/reset */
export interface MfaResetResult {
  email_delivery: EmailDelivery;
}

// ---------------------------------------------------------------------------
// System administration and the announcement
// ---------------------------------------------------------------------------

/** PUT /admin/settings/registration, and `registration` of GET /admin/system. */
export interface RegistrationSetting {
  /** What visitors get: the server configuration and the panel's switch. */
  enabled: boolean;
  /** Closed in the server configuration; the panel cannot open it. */
  locked_by_server: boolean;
}

/** GET /admin/system (system administrator only). */
export interface SystemStatus {
  version: string;
  uptime_seconds: number;
  schema_version: number | null;
  database_size_bytes: number;
  providers: ReadonlyArray<{ name: string; configured: boolean }>;
  ai_enabled: boolean;
  email_delivery: EmailDelivery;
  admin_mfa_required: boolean;
  registration: RegistrationSetting;
  cache: { entries: number; size_bytes?: number | null; ttl_hours?: number | null };
  /** Stored accounts per role; the system administrator is not counted. */
  accounts_by_role: Readonly<Record<string, number>>;
}

export type AnnouncementLevel = "info" | "warning";

/** The single active announcement. `message` is plain text, never HTML. */
export interface Announcement {
  message: string;
  level: string;
  expires_at: string | null;
  updated_at: string;
}

export type AnnouncementStatus = "active" | "expired" | "removed" | "replaced";

/** One of the last 50 announcements. `published_at` is the active one's `updated_at`. */
export interface AnnouncementItem {
  id: number;
  message: string;
  level: string;
  published_at: string;
  expires_at: string | null;
  ended_at: string | null;
  status: AnnouncementStatus;
  /** Null for the system administrator, who has no stored account. */
  read: boolean | null;
}

export interface AnnouncementList {
  announcements: AnnouncementItem[];
  unread_count: number | null;
}

export interface AnnouncementInput {
  message: string;
  level: AnnouncementLevel;
  /** UTC ISO-8601 with Z, or null for no end. */
  expires_at: string | null;
}
