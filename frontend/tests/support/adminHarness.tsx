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
