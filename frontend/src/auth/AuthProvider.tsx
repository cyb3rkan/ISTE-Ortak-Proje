/**
 * Auth provider — owns the in-memory auth state for the app.
 *
 * On mount (in `jwt` mode) it attempts a silent refresh: if the user still
 * has a valid httpOnly refresh cookie from a previous visit, they are
 * transparently signed back in without re-entering credentials. The access
 * token itself is never persisted — only the refresh cookie (httpOnly,
 * managed by the browser) survives a reload.
 *
 * An administrator can change the account's role while it is signed in; the
 * server applies that at once. The account is therefore read again when the
 * tab is shown, every minute while it is visible, when a request is refused
 * because of the role, and from each token refresh. A failed background check
 * changes nothing.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";

import { config } from "@/lib/config";
import { clearAllAnalysisLogs } from "@/lib/analysisLog";
import { clearAllRecent } from "@/lib/recentAnalyses";
import { AuthApiError, fetchMe, loginRequest, logoutRequest, mfaLoginRequest } from "./authApi";
import type { AuthContextValue, AuthUser, LoginRequest, MfaProof } from "./authTypes";
import { onRoleRefused } from "./roleEvents";
import {
  clearAccessToken,
  getAccessToken,
  setAccessToken,
  setSessionLostHandler,
  setSessionUserHandler,
  tryRefreshAccessToken,
} from "./tokenStore";
import { AuthContext } from "./useAuth";

const ROLE_CHECK_MS = 60_000;

const ACCOUNT_FIELDS = ["username", "role", "admin_level", "email", "email_verified", "role_request"] as const;

function sameAccount(a: AuthUser, b: AuthUser): boolean {
  return ACCOUNT_FIELDS.every((field) => a[field] === b[field]);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<
    "unknown" | "anonymous" | "authenticated"
  >(config.authMode === "jwt" ? "unknown" : "anonymous");
  const [user, setUser] = useState<AuthUser | null>(null);
  const mounted = useRef(true);

  const goAnonymous = useCallback(() => {
    clearAccessToken();
    // Logout or session loss: the tab's "Son analizlerim" list goes too.
    clearAllRecent();
    clearAllAnalysisLogs();
    setUser(null);
    setStatus("anonymous");
  }, []);

  // Wire the token store's "session lost" hook (fired when a refresh fails
  // mid-session) to drop us back to the anonymous state.
  useEffect(() => {
    setSessionLostHandler(() => {
      if (mounted.current) goAnonymous();
    });
    return () => setSessionLostHandler(null);
  }, [goAnonymous]);

  // Keep an open session's account current (see the file comment).
  const signedIn = status === "authenticated";
  useEffect(() => {
    if (!signedIn || config.authMode !== "jwt") return;
    let active = true;
    let checking = false;
    let expired: string | null = null;
    const apply = (next: AuthUser) => {
      if (active) setUser((current) => (current && sameAccount(current, next) ? current : next));
    };

    async function check(returning: boolean) {
      const token = getAccessToken();
      if (checking || token === null || document.hidden) return;
      if (!returning && token === expired) return;
      checking = true;
      try {
        const me = await fetchMe(token);
        // A token set meanwhile brought its own account.
        if (getAccessToken() === token) apply(me);
      } catch (err) {
        // Coming back after the access token expired: renew it as any request
        // would. The timer never does, so it cannot keep an idle session alive.
        if (!active || !(err instanceof AuthApiError) || err.status !== 401) return;
        expired = token;
        if (returning) await tryRefreshAccessToken();
      } finally {
        checking = false;
      }
    }

    const onVisible = () => void check(true);
    const timer = setInterval(() => void check(false), ROLE_CHECK_MS);
    document.addEventListener("visibilitychange", onVisible);
    const stopListening = onRoleRefused(() => void check(false));
    setSessionUserHandler(apply);
    return () => {
      active = false;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
      stopListening();
      setSessionUserHandler(null);
    };
  }, [signedIn]);

  // Silent refresh on first load (jwt mode only).
  useEffect(() => {
    mounted.current = true;
    if (config.authMode !== "jwt") {
      return () => {
        mounted.current = false;
      };
    }
    void (async () => {
      const token = await tryRefreshAccessToken();
      if (!mounted.current) return;
      if (!token) {
        setStatus("anonymous");
        return;
      }
      // Hydrate user details from /auth/me using the freshly minted token.
      try {
        const me = await fetchMe(token);
        if (!mounted.current) return;
        setUser(me);
        setStatus("authenticated");
      } catch {
        if (!mounted.current) return;
        goAnonymous();
      }
    })();
    return () => {
      mounted.current = false;
    };
    // goAnonymous is stable (useCallback with no deps).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const login = useCallback(async (credentials: LoginRequest) => {
    const result = await loginRequest(credentials);
    setAccessToken(result.access_token);
    setUser(result.user);
    setStatus("authenticated");
  }, []);

  const completeMfaLogin = useCallback(async (mfaToken: string, proof: MfaProof) => {
    const result = await mfaLoginRequest(mfaToken, proof);
    setAccessToken(result.access_token);
    setUser(result.user);
    setStatus("authenticated");
  }, []);

  const logout = useCallback(async () => {
    await logoutRequest(getAccessToken());
    goAnonymous();
  }, [goAnonymous]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      login,
      completeMfaLogin,
      logout,
      getAccessToken,
    }),
    [status, user, login, completeMfaLogin, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
