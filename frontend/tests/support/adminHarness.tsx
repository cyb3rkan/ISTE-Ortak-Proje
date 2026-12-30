/**
 * Shared harness of the administrator tests: sessions of both levels, a fetch
 * stub routed by method + path, and a renderer with a fake session. Each test
 * file still mocks `@/lib/config` itself (vi.mock is hoisted per file).
 */
import type { ReactNode } from "react";
import { vi } from "vitest";
import { render } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";

import type { AdminUser, AuthContextValue, AuthUser } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { AppShell } from "@/components/layout/AppShell";
import { pageRoutes } from "@/routes";

export const SYSTEM: AuthUser = { username: "root", role: "admin", admin_level: "system" };
export const MANAGER: AuthUser = {
  username: "boss1", role: "admin", admin_level: "manager", email: "boss1@example.com", email_verified: true,
};

export function account(over: Partial<AdminUser> = {}): AdminUser {
  return {
    id: 3, username: "plain1", email: "plain1@example.com", role: "user",
    email_verified: true, is_active: true, requested_role: null,
    created_at: "2026-10-31T01:57:04Z", mfa_enabled: false, last_login_at: "2026-12-20T09:00:00Z",
    ...over,
  };
}

export function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

export function problem(code: string, status: number, detail = "sunucu metni", extra: object = {}): Response {
  return new Response(
    JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail, ...extra }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}

export type Reply = Response | ((url: URL, init: RequestInit) => Response | Promise<Response>);

/** `routes["PUT /admin/announcement"]`; a missing route fails the request loudly. */
export function stubApi(routes: Record<string, Reply>) {
  const mock = vi.fn(async (raw: string | URL, init: RequestInit = {}) => {
    const url = new URL(String(raw), "http://localhost");
    const key = `${init.method ?? "GET"} ${url.pathname.replace(/^.*\/api\/v1/, "")}`;
    const reply = routes[key];
    if (!reply) throw new Error(`unexpected request: ${key}`);
    return reply instanceof Response ? reply.clone() : reply(url, init);
  });
  vi.stubGlobal("fetch", mock);
  return {
    mock,
    calls: (key: string) =>
      mock.mock.calls
        .map(([raw, init]) => ({ url: new URL(String(raw), "http://localhost"), init: (init ?? {}) as RequestInit }))
        .filter(({ url, init }) => `${init.method ?? "GET"} ${url.pathname.replace(/^.*\/api\/v1/, "")}` === key),
  };
}

export const EMPTY_AUDIT = json({ entries: [], total: 0, limit: 20, offset: 0 });

export function session(user: AuthUser | null): AuthContextValue {
  return {
    status: user ? "authenticated" : "anonymous", user,
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "test-token",
  };
}

export const where = { current: "" };
function LocationProbe() {
  const loc = useLocation();
  where.current = `${loc.pathname}${loc.search}`;
  return null;
}

export function renderAs(user: AuthUser | null, ui: ReactNode, path = "/admin/users") {
  const tree = (u: AuthUser | null) => (
    <MemoryRouter initialEntries={[path]}>
      <AuthContext.Provider value={session(u)}>
        <Routes>
          <Route path="*" element={<>{ui}<LocationProbe /></>} />
        </Routes>
      </AuthContext.Provider>
    </MemoryRouter>
  );
  return render(tree(user));
}

export const SYSTEM_STATUS = {
  version: "2.0.0", uptime_seconds: 93_900, schema_version: 11, database_size_bytes: 110_592,
  providers: [{ name: "VirusTotal", configured: true }, { name: "Shodan", configured: false }],
  ai_enabled: true, email_delivery: "not_configured", admin_mfa_required: true,
  registration: { enabled: true, locked_by_server: false },
  cache: { entries: 12, hits: null, misses: null, size_bytes: 34_816, ttl_hours: 24 },
  accounts_by_role: { user: 5, analyst: 2, admin: 1 },
};

export const AI_STATUS = {
  key_configured: true, enabled: true, available: true, model: "llama-test",
  last_call: { result: "ok", at: "2026-12-30T08:00:00Z" },
  today: { comments: 4, prompt_tokens: 9000, completion_tokens: 2100, total_tokens: 11_100 },
  limits: { user_daily: 10, server_daily: 40 }, resets_at: "2026-12-31T00:00:00Z",
};

/** What the shell itself asks for on every page. */
export const SHELL_ROUTES: Record<string, Reply> = {
  "GET /health": json({ status: "ok", service: "ioc-enricher", version: "2.0.0", providers_configured: 1, ai_enabled: false }),
  "GET /announcements": json({ announcements: [], unread_count: 0 }),
  // The system administrator's home page.
  "GET /admin/ai": json(AI_STATUS),
};

/** The real page routes for this session, without the shell. */
export function renderPages(user: AuthUser | null, path: string) {
  return renderAs(user, <Routes>{pageRoutes}</Routes>, path);
}

/** The whole application (shell and pages); `become` changes the session's account in place. */
export function renderApp(
  user: AuthUser | null, path = "/", status: AuthContextValue["status"] = user ? "authenticated" : "anonymous",
) {
  const tree = (u: AuthUser | null, s: AuthContextValue["status"]) => (
    <MemoryRouter initialEntries={[path]}>
      <AuthContext.Provider value={{ ...session(u), status: s }}>
        <AppShell>
          <Routes>{pageRoutes}</Routes>
          <LocationProbe />
        </AppShell>
      </AuthContext.Provider>
    </MemoryRouter>
  );
  const view = render(tree(user, status));
  return { ...view, become: (next: AuthUser | null) => view.rerender(tree(next, next ? "authenticated" : "anonymous")) };
}
