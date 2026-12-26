/**
 * Yönetici API istemcisi: denetim kaydı filtreleri sorguya doğru yazılır,
 * yeni alanlar (mfa_enabled, last_login_at, target_username, target_exists)
 * tip olarak doğrulanır; eski backend'in alanları olmayan yanıtı da kabul edilir.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { listAdminUsers, listAudit } from "@/auth/adminUsersApi";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";

const fetchMock = vi.fn();

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  setAccessToken("t");
});
afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
});

const USER = {
  id: 1, username: "ayse", email: "a@example.com", role: "user", email_verified: true,
  is_active: true, requested_role: null, created_at: "2026-10-31T01:57:04Z",
};
const ENTRY = { id: 1, at: "2026-12-26T10:00:00Z", actor: "admin", actor_account_id: null, target_id: 3, action: "role", detail: null };

describe("listAudit", () => {
  it("filtreleri sorguya yazar; işlem türü tekrarlanır", async () => {
    fetchMock.mockResolvedValueOnce(json({ entries: [], total: 0, limit: 20, offset: 40 }));
    await listAudit({
      limit: 20, offset: 40, actions: ["status", "delete"], accountId: 7,
      since: "2026-12-25T21:00:00Z", until: "2026-12-26T21:00:00Z",
    });
    const url = new URL(String(fetchMock.mock.calls[0][0]), "http://x");
    expect(url.pathname).toMatch(/\/api\/v1\/admin\/audit$/);
    expect(url.searchParams.getAll("action")).toEqual(["status", "delete"]);
    expect(url.searchParams.get("account_id")).toBe("7");
    expect(url.searchParams.get("since")).toBe("2026-12-25T21:00:00Z");
    expect(url.searchParams.get("until")).toBe("2026-12-26T21:00:00Z");
    expect(url.searchParams.get("limit")).toBe("20");
    expect(url.searchParams.get("offset")).toBe("40");
  });

  it("filtresiz istekte yalnızca limit ve offset gönderir", async () => {
    fetchMock.mockResolvedValueOnce(json({ entries: [], total: 0, limit: 6, offset: 0 }));
    await listAudit({ limit: 6, offset: 0 });
    expect(String(fetchMock.mock.calls[0][0])).toMatch(/\/admin\/audit\?limit=6&offset=0$/);
  });

  it("target_username ve target_exists'i kabul eder, yanlış tipi reddeder", async () => {
    fetchMock.mockResolvedValueOnce(json({ entries: [{ ...ENTRY, target_username: null, target_exists: false }], total: 1 }));
    const page = await listAudit({ limit: 20, offset: 0 });
    expect(page.entries[0].target_exists).toBe(false);

    fetchMock.mockResolvedValueOnce(json({ entries: [{ ...ENTRY, target_exists: "no" }], total: 1 }));
    await expect(listAudit({ limit: 20, offset: 0 })).rejects.toThrow(/beklenmeyen bir denetim kaydı/);
  });
});

describe("listAdminUsers", () => {
  it("mfa_enabled ve last_login_at alanlarını kabul eder", async () => {
    fetchMock.mockResolvedValueOnce(json({ users: [{ ...USER, mfa_enabled: true, last_login_at: null }] }));
    const [u] = await listAdminUsers();
    expect(u.mfa_enabled).toBe(true);
    expect(u.last_login_at).toBeNull();
  });

  it("alanları olmayan eski yanıtı da kabul eder", async () => {
    fetchMock.mockResolvedValueOnce(json({ users: [USER] }));
    expect(await listAdminUsers()).toHaveLength(1);
  });

  it("yanlış tipteki yeni alanları reddeder", async () => {
    fetchMock.mockResolvedValueOnce(json({ users: [{ ...USER, mfa_enabled: "yes" }] }));
    await expect(listAdminUsers()).rejects.toThrow(/beklenmeyen bir kullanıcı/);
    fetchMock.mockResolvedValueOnce(json({ users: [{ ...USER, last_login_at: 5 }] }));
    await expect(listAdminUsers()).rejects.toThrow(/beklenmeyen bir kullanıcı/);
  });
});
