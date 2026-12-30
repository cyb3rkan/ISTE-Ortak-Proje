import { expect, type Page, type Route } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * Stateful fake of the administrator API for both levels; no real backend is
 * contacted. `ADMIN_SHOTS=<folder>` writes the screenshots there.
 */
const SHOTS = process.env.ADMIN_SHOTS;
const NOW = new Date("2026-12-29T09:00:00Z"); // İstanbul 12:00
export type Level = "system" | "manager";
export interface Announcement { message: string; level: string; expires_at: string | null; updated_at: string }
export interface HistoryItem {
  id: number; message: string; level: string; published_at: string; expires_at: string | null;
  ended_at: string | null; status: string; read: boolean | null;
}
const AI = {
  key_configured: true, enabled: true, available: true, model: "llama-3.3-70b-versatile",
  last_call: { result: "ok", at: "2026-12-29T08:30:00Z" },
  today: { comments: 14, prompt_tokens: 21_400, completion_tokens: 6_300, total_tokens: 27_700 },
  limits: { user_daily: 10, server_daily: 100 }, resets_at: "2026-12-30T00:00:00Z",
};
type AiStatus = typeof AI;
export interface AdminMock {
  requests: Array<{ method: string; path: string; query: URLSearchParams; body: unknown }>;
  announcement: Announcement | null;
  /** Ended announcements, newest first (GET /announcements shows them below the active one). */
  history: HistoryItem[];
  ai: AiStatus;
  /** Error code every /admin request is refused with. */
  refuse: string | null;
  truncated: boolean;
}

function reply(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
}
function refuse(route: Route, code: string, status = 403) {
  return route.fulfill({
    status, contentType: "application/problem+json",
    body: JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail: "ham sunucu metni" }),
  });
}

export async function installAdminApi(page: Page, level: Level): Promise<AdminMock> {
  const mock: AdminMock = { requests: [], announcement: null, history: [], ai: AI, refuse: null, truncated: true };
  const ACTIVE_ID = 100;
  const account = (o: { id: number; [key: string]: unknown }): Record<string, unknown> & { id: number } => ({
    email: "kisi@ornek.com", role: "user", email_verified: true, is_active: true, requested_role: null,
    created_at: "2026-11-02T10:00:00Z", mfa_enabled: false, last_login_at: "2026-12-28T08:15:00Z", ...o,
  });
  let users = [
    account({ id: 27, username: "mert.e", requested_role: "analyst" }),
    account({ id: 19, username: "zeynep.b", role: "analyst", mfa_enabled: true }),
    account({ id: 8, username: "eski.hesap", is_active: false, last_login_at: null }),
    account({ id: 4, username: "soc.admin", role: "admin", mfa_enabled: true }),
  ];
  const entry = (id: number, at: string, action: string, detail: string | null, target: [number, string] | null) => ({
    id, at, actor: "admin", actor_account_id: null, target_id: target?.[0] ?? null, action, detail,
    target_username: target?.[1] ?? null, target_exists: target !== null,
  });
  const audit = [
    entry(9, "2026-12-29T08:40:00Z", "announcement-set", "level=warning until=-", null),
    entry(8, "2026-12-29T08:10:00Z", "mfa-reset", null, [19, "zeynep.b"]),
    entry(7, "2026-12-28T14:00:00Z", "status", "active->inactive; reason=Uzun süredir kullanılmıyor", [8, "eski.hesap"]),
    entry(6, "2026-12-28T13:00:00Z", "sessions-revoke", null, [8, "eski.hesap"]),
    entry(5, "2026-12-28T12:00:00Z", "registration", "closed->open", null),
    entry(4, "2026-12-27T09:00:00Z", "audit-export", "rows=10000 total=12500", null),
  ];
  let registration = true;

  await page.clock.setFixedTime(NOW);
  await installApiMock(page, { authed: true, role: "admin", bootstrap: level === "system" });
  const handle = async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace(/^.*\/api\/v1/, "");
    const method = request.method();
    mock.requests.push({ method, path, query: url.searchParams, body: request.postData() ? request.postDataJSON() : null });
    if (path === "/announcements") {
      const read = level === "system" ? null : true;
      const a = mock.announcement;
      const active = a
        ? [{ id: ACTIVE_ID, message: a.message, level: a.level, published_at: a.updated_at, expires_at: a.expires_at, ended_at: null, status: "active", read }]
        : [];
      return reply(route, { announcements: [...active, ...mock.history], unread_count: level === "system" ? null : 0 });
    }
    if (mock.refuse) return refuse(route, mock.refuse);
    const systemOnly =
      path === "/admin/system" || path === "/admin/settings/registration" || path === "/admin/audit/export" || path === "/admin/ai" || path === "/admin/settings/ai" ||
      method === "DELETE" && !path.startsWith("/admin/announcement");
    if (systemOnly && level !== "system") return refuse(route, "system-admin-required");

    // The manager decides requests and writes announcements; the system level cannot.
    if (level === "system" && (path.startsWith("/admin/announcement") || path.endsWith("/role-request") || path.endsWith("/usage"))) return refuse(route, "manager-admin-required");

    if (path === "/admin/users") return reply(route, { users });
    if (path === "/admin/audit") {
      const actions = url.searchParams.getAll("action");
      const target = url.searchParams.get("account_id");
      const visible = level === "system" ? audit : audit.filter((e) => !["registration", "cache-clear", "audit-export"].includes(e.action));
      const rows = visible.filter((e) => (!actions.length || actions.includes(e.action)) && (!target || e.target_id === Number(target)));
      return reply(route, { entries: rows, total: rows.length, limit: 20, offset: 0 });
    }
    if (path === "/admin/audit/export") {
      return route.fulfill({
        status: 200, contentType: "text/csv; charset=utf-8", body: "\uFEFFid,at\r\n9,2026\r\n",
        headers: { "X-Audit-Export-Truncated": String(mock.truncated), "X-Audit-Export-Total": "12500" },
      });
    }
    if (path === "/admin/system") {
      return reply(route, {
        version: "2.0.0", uptime_seconds: 93_900, schema_version: 11, database_size_bytes: 110_592,
        providers: ["VirusTotal", "AbuseIPDB", "Shodan", "AlienVault OTX", "CrowdSec", "ZeroBounce"].map((name, i) => ({ name, configured: i < 4 })),
        ai_enabled: true, email_delivery: "not_configured", admin_mfa_required: true,
        registration: { enabled: registration, locked_by_server: false },
        cache: { entries: 1284, hits: null, misses: null, size_bytes: 19_503_513, ttl_hours: 24 },
        accounts_by_role: { user: 2, analyst: 1, admin: 1 },
      });
    }
    if (path === "/admin/settings/registration") {
      registration = (request.postDataJSON() as { enabled: boolean }).enabled;
      return reply(route, { enabled: registration, locked_by_server: false });
    }
    if (path === "/admin/ai") return reply(route, mock.ai);
    if (path === "/admin/settings/ai") {
      const input = request.postDataJSON() as { enabled?: boolean; user_daily_limit?: number; server_daily_limit?: number };
      const enabled = input.enabled ?? mock.ai.enabled;
      mock.ai = {
        ...mock.ai, enabled, available: enabled,
        limits: {
          user_daily: input.user_daily_limit ?? mock.ai.limits.user_daily,
          server_daily: input.server_daily_limit ?? mock.ai.limits.server_daily,
        },
      };
      return reply(route, mock.ai);
    }
    const gone = /^\/admin\/announcements\/(\d+)$/.exec(path);
    if (gone && method === "DELETE") {
      const id = Number(gone[1]);
      if (id === ACTIVE_ID) mock.announcement = null;
      mock.history = mock.history.filter((h) => h.id !== id);
      return reply(route, { deleted: true, id });
    }
    if (path === "/admin/announcement") {
      if (method === "DELETE") {
        const a = mock.announcement;
        if (a) {
          mock.history = [{
            id: 99, message: a.message, level: a.level, published_at: a.updated_at, expires_at: a.expires_at,
            ended_at: "2026-12-29T09:00:00Z", status: "removed", read: true,
          }, ...mock.history];
        }
        mock.announcement = null;
        return reply(route, { cleared: true });
      }
      mock.announcement = { ...(request.postDataJSON() as Omit<Announcement, "updated_at">), updated_at: "2026-12-29T09:00:00Z" };
      return reply(route, { announcement: mock.announcement });
    }
    const m = /^\/admin\/users\/(\d+)\/(.+)$/.exec(path);
    const user = m ? users.find((u) => u.id === Number(m[1])) : undefined;
    const removed = /^\/admin\/users\/(\d+)$/.exec(path);
    if (removed && method === "DELETE") {
      users = users.filter((u) => u.id !== Number(removed[1]));
      return reply(route, { deleted: true });
    }
    if (m && user) {
      if (m[2] === "usage") {
        return reply(route, {
          id: user.id, day: "2026-12-29", ai_comments_today: 2,
          providers: ["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"].map((provider, i) => ({
            provider, requests_today: i * 4, requests_this_month: i * 130,
          })),
        });
      }
      if (m[2] === "sessions/revoke") return reply(route, { revoked: true, id: user.id });
      if (m[2] === "password-reset") return reply(route, { status: "accepted", id: user.id }, 202);
      if (m[2] === "mfa/reset") {
        user.mfa_enabled = false;
        return reply(route, { mfa_reset: true, id: user.id, email_delivery: "not_configured" });
      }
      if (m[2] === "role") {
        user.role = (request.postDataJSON() as { role: string }).role;
        user.requested_role = null;
        return reply(route, user);
      }
      if (m[2] === "status") {
        user.is_active = (request.postDataJSON() as { is_active: boolean }).is_active;
        return reply(route, user);
      }
    }
    return reply(route, { detail: "Not mocked." }, 404);
  };
  await page.route("**/api/v1/admin/**", handle);
  await page.route("**/api/v1/announcements", handle);
  return mock;
}

export async function shot(page: Page, name: string, fullPage = true) {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage });
}
export async function noOverflow(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
}
