/**
 * Yönetici kullanıcı yönetimi (`/admin/users`) — sözleşme:
 * docs/tr/security/accounts-api-contract.md.
 *
 *  - Yalnızca Yönetici oturumu istek gönderir; diğer roller bilgi mesajı görür.
 *  - SOC talebi onay / red, rol atama ve hesap durumu doğru gövdeyle,
 *    Bearer token ile gönderilir; sonuç yalnızca backend yanıtından yansıtılır.
 *  - Kendi hesabı ve (başlangıç yöneticisi değilse) admin hesapları kilitlidir;
 *    Yönetici rolü yalnızca başlangıç yöneticisine sunulur.
 *  - Navigasyondaki "Kullanıcılar" bağlantısı yalnızca Yönetici'ye görünür.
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

import type { AdminUser, AuthContextValue, AuthUser } from "@/auth/authTypes";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { Sidebar } from "@/components/layout/Sidebar";
import { AdminUsersPage } from "@/pages/AdminUsersPage";

const BOOTSTRAP: AuthUser = { username: "admin", role: "admin" };
const STORED_ADMIN: AuthUser = {
  username: "boss1", role: "admin", email: "boss1@example.com", email_verified: true,
};

function user(over: Partial<AdminUser>): AdminUser {
  return {
    id: 1, username: "ayse", email: "ayse@example.com", role: "user",
    email_verified: true, is_active: true, requested_role: null,
    created_at: "2026-10-31T01:57:04Z", ...over,
  };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status, headers: { "content-type": "application/json" },
  });
}

function problem(code: string, status: number, detail: string): Response {
  return new Response(
    JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}

function authAs(account: AuthUser | null): AuthContextValue {
  return {
    status: account ? "authenticated" : "anonymous",
    user: account,
    login: async () => undefined,
    logout: async () => undefined,
    getAccessToken: () => "test-token",
  };
}

function renderWith(account: AuthUser | null, ui: ReactNode = <AdminUsersPage />) {
  return render(
    <MemoryRouter>
      <AuthContext.Provider value={authAs(account)}>{ui}</AuthContext.Provider>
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

function call(index: number): [string, RequestInit] {
  return fetchMock.mock.calls[index] as [string, RequestInit];
}

describe("AdminUsersPage — erişim", () => {
  it.each([
    ["Normal Kullanıcı", { username: "u", role: "user" }],
    ["SOC Ekip Üyesi", { username: "s", role: "analyst" }],
  ])("%s için istek göndermez ve bilgi gösterir", (_label, account) => {
    renderWith(account);
    expect(screen.getByText("Bu sayfa yalnızca Yönetici rolüne açıktır.")).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("navigasyonda Kullanıcılar bağlantısı yalnızca Yönetici'ye görünür", () => {
    const { unmount } = renderWith({ username: "u", role: "user" }, <Sidebar />);
    expect(screen.queryByRole("link", { name: "Kullanıcılar" })).not.toBeInTheDocument();
    unmount();
    renderWith(BOOTSTRAP, <Sidebar />);
    expect(screen.getByRole("link", { name: "Kullanıcılar" })).toHaveAttribute("href", "/admin/users");
  });
});

describe("AdminUsersPage — yönetim", () => {
  it("listeyi Bearer token ile çeker; bekleyen SOC talebini öne alır", async () => {
    responses.push(json({ users: [
      user({ id: 1, username: "plain1" }),
      user({ id: 2, username: "soc1", requested_role: "analyst" }),
    ] }));
    renderWith(BOOTSTRAP);

    expect(await screen.findByTestId("admin-users-summary")).toHaveTextContent("2 hesap · 1 bekleyen SOC talebi");
    const [url, init] = call(0);
    expect(url).toMatch(/\/api\/v1\/admin\/users$/);
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
    const items = screen.getAllByRole("listitem");
    expect(items[0]).toHaveAttribute("data-testid", "admin-user-soc1");
    expect(within(items[0]).getByTestId("role-request")).toHaveTextContent("SOC Ekip Üyesi talebi onay bekliyor");
  });

  it("SOC talebini onaylar ve yalnızca backend yanıtını yansıtır", async () => {
    responses.push(json({ users: [user({ id: 2, username: "soc1", requested_role: "analyst" })] }));
    renderWith(BOOTSTRAP);
    const row = await screen.findByTestId("admin-user-soc1");

    responses.push(json(user({ id: 2, username: "soc1", role: "analyst", requested_role: null })));
    await userEvent.click(within(row).getByRole("button", { name: "Onayla" }));

    const [url, init] = call(1);
    expect(url).toMatch(/\/admin\/users\/2\/role-request$/);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ decision: "approve" });
    expect(await screen.findByTestId("admin-users-notice")).toHaveTextContent("SOC talebi onaylandı");
    expect(within(screen.getByTestId("admin-user-soc1")).queryByTestId("role-request")).not.toBeInTheDocument();
    expect(within(screen.getByTestId("admin-user-soc1")).getByTestId("user-role")).toHaveTextContent("SOC Ekip Üyesi");
  });

  it("rol atar ve hesap durumunu değiştirir", async () => {
    responses.push(json({ users: [user({ id: 3, username: "plain1" })] }));
    renderWith(BOOTSTRAP);
    const row = await screen.findByTestId("admin-user-plain1");

    await userEvent.selectOptions(within(row).getByLabelText("Rol"), "analyst");
    responses.push(json(user({ id: 3, username: "plain1", role: "analyst" })));
    await userEvent.click(within(row).getByRole("button", { name: "Rolü kaydet" }));
    expect(JSON.parse(String(call(1)[1].body))).toEqual({ role: "analyst" });
    expect(call(1)[0]).toMatch(/\/admin\/users\/3\/role$/);

    responses.push(json(user({ id: 3, username: "plain1", role: "analyst", is_active: false })));
    await userEvent.click(within(row).getByRole("button", { name: "Hesabı pasifleştir" }));
    await userEvent.click(within(row).getByRole("button", { name: "Evet, pasifleştir" }));
    expect(JSON.parse(String(call(2)[1].body))).toEqual({ is_active: false });
    expect(await within(screen.getByTestId("admin-user-plain1")).findByText("Pasif")).toBeInTheDocument();
  });

  it("backend reddederse hatayı gösterir, durumu değiştirmez", async () => {
    responses.push(json({ users: [user({ id: 4, username: "plain1" })] }));
    renderWith(STORED_ADMIN);
    const row = await screen.findByTestId("admin-user-plain1");
    responses.push(problem("admin-protected", 403, "Yönetici hesaplarını yalnızca başlangıç yöneticisi değiştirebilir."));
    await userEvent.click(within(row).getByRole("button", { name: "Hesabı pasifleştir" }));
    await userEvent.click(within(row).getByRole("button", { name: "Evet, pasifleştir" }));
    expect(await within(row).findByRole("alert")).toHaveTextContent("yalnızca başlangıç yöneticisi");
    expect(within(row).getByText("Etkin")).toBeInTheDocument();
  });

  it("pasifleştirme onay ister; Vazgeç istek göndermez", async () => {
    responses.push(json({ users: [user({ id: 6, username: "plain1" })] }));
    renderWith(BOOTSTRAP);
    const row = await screen.findByTestId("admin-user-plain1");
    const callsBefore = fetchMock.mock.calls.length;
    await userEvent.click(within(row).getByRole("button", { name: "Hesabı pasifleştir" }));
    expect(within(row).getByTestId("admin-deactivate-confirm")).toHaveTextContent("plain1 pasifleştirilsin mi?");
    await userEvent.click(within(row).getByRole("button", { name: "Vazgeç" }));
    expect(fetchMock.mock.calls.length).toBe(callsBefore);
    expect(within(row).getByText("Etkin")).toBeInTheDocument();
  });

  it("kullanıcı adı/e-posta ile arar ve duruma göre filtreler", async () => {
    responses.push(json({ users: [
      user({ id: 7, username: "ayse", email: "ayse@example.com" }),
      user({ id: 8, username: "mehmet", email: "m.kaya@example.com", is_active: false }),
      user({ id: 9, username: "zeynep", email: "zeynep@example.com", requested_role: "analyst" }),
    ] }));
    renderWith(BOOTSTRAP);
    await screen.findByTestId("admin-user-ayse");

    await userEvent.type(screen.getByTestId("admin-users-search"), "KAYA");
    expect(screen.getByTestId("admin-user-mehmet")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-ayse")).not.toBeInTheDocument();
    expect(screen.getByTestId("admin-users-filtered")).toHaveTextContent("1 / 3 hesap");

    await userEvent.clear(screen.getByTestId("admin-users-search"));
    await userEvent.selectOptions(screen.getByTestId("admin-users-filter"), "pending");
    expect(screen.getByTestId("admin-user-zeynep")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-mehmet")).not.toBeInTheDocument();

    await userEvent.selectOptions(screen.getByTestId("admin-users-filter"), "inactive");
    await userEvent.type(screen.getByTestId("admin-users-search"), "ayse");
    expect(screen.getByText("Aramaya uyan hesap yok.")).toBeInTheDocument();
  });

  it("kendi hesabını ve diğer admin hesaplarını kilitler; Yönetici rolünü yalnızca başlangıç yöneticisine sunar", async () => {
    responses.push(json({ users: [
      user({ id: 5, username: "boss1", email: "boss1@example.com", role: "admin" }),
      user({ id: 6, username: "boss2", email: "boss2@example.com", role: "admin" }),
      user({ id: 7, username: "plain1" }),
    ] }));
    renderWith(STORED_ADMIN);

    const self = await screen.findByTestId("admin-user-boss1");
    expect(within(self).getByText("Kendi hesabınızı buradan değiştiremezsiniz.")).toBeInTheDocument();
    expect(within(self).getByRole("button", { name: "Hesabı pasifleştir" })).toBeDisabled();

    const other = screen.getByTestId("admin-user-boss2");
    expect(within(other).getByLabelText("Rol")).toBeDisabled();

    const plain = screen.getByTestId("admin-user-plain1");
    const options = within(within(plain).getByLabelText("Rol")).getAllByRole("option").map((o) => (o as HTMLOptionElement).value);
    expect(options).toEqual(["user", "analyst"]);
  });

  it("başlangıç yöneticisine Yönetici rolü seçeneği sunulur", async () => {
    responses.push(json({ users: [user({ id: 7, username: "plain1" })] }));
    renderWith(BOOTSTRAP);
    const row = await screen.findByTestId("admin-user-plain1");
    const options = within(within(row).getByLabelText("Rol")).getAllByRole("option").map((o) => (o as HTMLOptionElement).value);
    expect(options).toEqual(["user", "analyst", "admin"]);
  });

  it("beklenmeyen yanıt şeklini reddeder", async () => {
    responses.push(json({ users: [{ id: "x" }] }));
    renderWith(BOOTSTRAP);
    expect(await screen.findByText(/beklenmeyen bir kullanıcı yanıtı/)).toBeInTheDocument();
  });
});
