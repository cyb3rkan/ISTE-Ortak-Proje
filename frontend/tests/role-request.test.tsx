/**
 * Self-service SOC role request on "Hesabım" (`POST /me/role-request`).
 *
 * Before, the SOC role could only be asked for on the registration form, so an
 * account already registered as an everyday user had no way to request it and
 * administrators never saw such a request. Now an everyday user can send the
 * request from the account page; it waits for an administrator (nothing is
 * granted by the client) and shows as pending. SOC members and admins are not
 * offered the request. The admin audit log names the new entry.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import type { ReactNode } from "react";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue, AuthUser } from "@/auth/authTypes";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { AccountSettingsPage } from "@/pages/AccountSettingsPage";
import { AdminUsersPage } from "@/pages/AdminUsersPage";

const USER: AuthUser = { username: "ayse", role: "user", email: "ayse@example.com", email_verified: true };

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function problem(code: string, status: number, detail: string): Response {
  return new Response(
    JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}

function renderAs(account: AuthUser, ui: ReactNode = <AccountSettingsPage />) {
  const value: AuthContextValue = {
    status: "authenticated", user: account,
    login: async () => undefined, logout: async () => undefined,
    getAccessToken: () => "test-token",
  };
  return render(
    <MemoryRouter>
      <AuthContext.Provider value={value}>{ui}</AuthContext.Provider>
    </MemoryRouter>,
  );
}

const fetchMock = vi.fn();
let responses: Response[] = [];

beforeEach(() => {
  responses = [];
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (url: string) => {
    const next = responses.shift();
    if (!next) throw new Error(`unexpected request: ${String(url)}`);
    return next;
  });
  vi.stubGlobal("fetch", fetchMock);
  setAccessToken("test-token");
});

afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
});

describe("Hesabım — SOC rolü talebi", () => {
  it("an everyday user sends the request; it is shown as pending", async () => {
    renderAs(USER);
    const section = screen.getByTestId("account-role-request");
    expect(section).toHaveTextContent(/yönetici onayı/i);

    responses.push(json({ role: "user", requested_role: "analyst" }));
    await userEvent.click(within(section).getByRole("button", { name: "SOC Ekip Üyesi rolü talep et" }));

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toMatch(/\/me\/role-request$/);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ role: "analyst" });
    expect(await within(section).findByTestId("role-request-pending")).toHaveTextContent(
      /SOC Ekip Üyesi talebiniz bir yöneticinin onayını bekliyor/,
    );
    expect(within(section).queryByRole("button", { name: /talep et/ })).not.toBeInTheDocument();
    // The role itself does not change on the client.
    expect(screen.getByTestId("account-identity")).toHaveTextContent("Rol: Normal Kullanıcı");
  });

  it("an already pending request is shown without a button", () => {
    renderAs({ ...USER, role_request: "analyst" });
    const section = screen.getByTestId("account-role-request");
    expect(within(section).getByTestId("role-request-pending")).toBeInTheDocument();
    expect(within(section).queryByRole("button")).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    ["SOC Ekip Üyesi", { ...USER, role: "analyst" }],
    ["Yönetici", { ...USER, role: "admin" }],
  ])("%s is not offered the request", (_label, account) => {
    renderAs(account);
    expect(screen.queryByTestId("account-role-request")).not.toBeInTheDocument();
  });

  it("shows the server's refusal and keeps the button", async () => {
    renderAs(USER);
    const section = screen.getByTestId("account-role-request");
    responses.push(problem("role-request-not-allowed", 409, "Rol talebi yalnızca Normal Kullanıcı hesapları için gereklidir."));
    await userEvent.click(within(section).getByRole("button", { name: "SOC Ekip Üyesi rolü talep et" }));
    expect(await within(section).findByRole("alert")).toHaveTextContent("yalnızca Normal Kullanıcı");
    expect(within(section).getByRole("button", { name: "SOC Ekip Üyesi rolü talep et" })).toBeEnabled();
  });
});

describe("Denetim kaydı", () => {
  it("names a refused duplicate provider key", async () => {
    responses.push(json({ users: [] }));
    responses.push(json({ entries: [], total: 0, limit: 6, offset: 0 })); // Genel bakış: son hareketler
    renderAs({ username: "admin", role: "admin" }, <AdminUsersPage />);
    responses.push(json({
      entries: [{
        id: 2, at: "2026-11-09T12:00:00Z", actor: "mehmet", actor_account_id: 8, target_id: 8,
        action: "provider-key-duplicate", detail: "virustotal",
      }],
      total: 1, limit: 20, offset: 0,
    }));
    await userEvent.click(await screen.findByRole("tab", { name: "Denetim kaydı" }));
    expect(await screen.findByTestId("audit-log")).toHaveTextContent("Başka hesaptaki API key denemesi");
  });

  it("names a request sent from the account page", async () => {
    responses.push(json({ users: [] }));
    responses.push(json({ entries: [], total: 0, limit: 6, offset: 0 })); // Genel bakış: son hareketler
    renderAs({ username: "admin", role: "admin" }, <AdminUsersPage />);
    responses.push(json({
      entries: [{
        id: 1, at: "2026-11-09T12:00:00Z", actor: "ayse", actor_account_id: 7, target_id: 7,
        action: "role-request-submitted", detail: "user->analyst",
      }],
      total: 1, limit: 20, offset: 0,
    }));
    await userEvent.click(await screen.findByRole("tab", { name: "Denetim kaydı" }));
    const log = await screen.findByTestId("audit-log");
    expect(log).toHaveTextContent("SOC talebi gönderildi");
  });
});
