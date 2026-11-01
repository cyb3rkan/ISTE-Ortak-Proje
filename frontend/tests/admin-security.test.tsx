/**
 * Yönetici güvenliği: iki aşamalı giriş (TOTP), MFA kurulumu, kullanıcı
 * silme (onaylı) ve denetim kaydı.
 *
 *  - Parolası doğru ama MFA'lı hesap ilk adımda oturum açmaz; kod adımı
 *    `mfa_token` ile `/auth/login/mfa`'ya gider. Kurtarma kodu da kullanılabilir.
 *  - MFA kurulumu: secret ve otpauth URI gösterilir, kodla etkinleştirilir,
 *    kurtarma kodları bir kez gösterilir; kapatma parola + kod ister.
 *  - Admin sayfası `mfa-required` alırsa kurulum sayfasına yönlendiren bir
 *    uyarı gösterir. Silme yalnızca onaydan sonra gönderilir.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import type { ReactNode } from "react";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import { AuthProvider } from "@/auth/AuthProvider";
import type { AdminUser, AuthContextValue, AuthUser } from "@/auth/authTypes";
import { clearAccessToken, getAccessToken, setAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { AdminUsersPage } from "@/pages/AdminUsersPage";
import { LoginPage } from "@/pages/LoginPage";
import { MfaSettingsPage } from "@/pages/MfaSettingsPage";

const BOOTSTRAP: AuthUser = { username: "admin", role: "admin" };
const STORED: AuthUser = { username: "boss1", role: "admin", email: "b@example.com", email_verified: true };

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function problem(code: string, status: number, detail: string): Response {
  return new Response(
    JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}

function adminUser(over: Partial<AdminUser>): AdminUser {
  return {
    id: 7, username: "ayse", email: "ayse@example.com", role: "user", email_verified: true,
    is_active: true, requested_role: null, created_at: "2026-10-31T01:57:04Z", ...over,
  };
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
  document.cookie = "";
});

afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
});

function call(index: number): [string, RequestInit] {
  return fetchMock.mock.calls[index] as [string, RequestInit];
}

function bodyOf(index: number): Record<string, unknown> {
  return JSON.parse(String(call(index)[1].body)) as Record<string, unknown>;
}

function authAs(account: AuthUser): AuthContextValue {
  return {
    status: "authenticated", user: account,
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "test-token",
  };
}

function renderAs(account: AuthUser, ui: ReactNode) {
  setAccessToken("test-token");
  return render(
    <MemoryRouter>
      <AuthContext.Provider value={authAs(account)}>{ui}</AuthContext.Provider>
    </MemoryRouter>,
  );
}

// --- sign-in --------------------------------------------------------------------------

const LOGIN_OK = {
  access_token: "access-after-mfa", token_type: "bearer", expires_in: 900,
  user: { username: "boss1", role: "admin" },
};

function renderLogin() {
  return render(
    <MemoryRouter initialEntries={["/login"]}>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/" element={<p>dashboard</p>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

async function passwordStep() {
  responses.push(problem("authentication-required", 401, "no cookie")); // silent refresh
  responses.push(json({ mfa_required: true, mfa_token: "mfa-tok", expires_in: 300 }));
  renderLogin();
  await userEvent.type(await screen.findByTestId("login-username"), "boss1");
  await userEvent.type(screen.getByTestId("login-password"), "Correct-Horse-Battery-9");
  await userEvent.click(screen.getByTestId("login-submit"));
  return screen.findByTestId("mfa-code");
}

describe("İki aşamalı giriş", () => {
  it("parola adımı oturum açmaz; kod adımı mfa_token ile tamamlar", async () => {
    const codeInput = await passwordStep();
    expect(getAccessToken()).toBeNull();
    expect(screen.queryByTestId("login-password")).not.toBeInTheDocument();
    expect(codeInput).toHaveAttribute("autocomplete", "one-time-code");

    responses.push(json(LOGIN_OK));
    await userEvent.type(codeInput, "123456");
    await userEvent.click(screen.getByTestId("mfa-submit"));

    expect(await screen.findByText("dashboard")).toBeInTheDocument();
    expect(getAccessToken()).toBe("access-after-mfa");
    const [url] = call(2);
    expect(url).toMatch(/\/api\/v1\/auth\/login\/mfa$/);
    expect(bodyOf(2)).toEqual({ mfa_token: "mfa-tok", code: "123456" });
  });

  it("kurtarma koduyla da tamamlanabilir", async () => {
    await passwordStep();
    await userEvent.click(screen.getByTestId("mfa-use-recovery"));
    responses.push(json(LOGIN_OK));
    await userEvent.type(screen.getByTestId("mfa-recovery"), "abcde-fgh23");
    await userEvent.click(screen.getByTestId("mfa-submit"));
    await screen.findByText("dashboard");
    expect(bodyOf(2)).toEqual({ mfa_token: "mfa-tok", recovery_code: "abcde-fgh23" });
  });

  it("yanlış kodda hata gösterir ve oturum açmaz", async () => {
    const codeInput = await passwordStep();
    responses.push(problem("authentication-required", 401, "Doğrulama kodu geçersiz veya süresi dolmuş."));
    await userEvent.type(codeInput, "000000");
    await userEvent.click(screen.getByTestId("mfa-submit"));
    expect(await screen.findByRole("alert")).toHaveTextContent("Doğrulama kodu geçersiz");
    expect(getAccessToken()).toBeNull();
  });

  it("6 haneden farklı kodu göndermez", async () => {
    const codeInput = await passwordStep();
    await userEvent.type(codeInput, "12ab");
    await userEvent.click(screen.getByTestId("mfa-submit"));
    expect(await screen.findByRole("alert")).toHaveTextContent("6 haneli");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("baştan başla parola adımına döner", async () => {
    await passwordStep();
    await userEvent.click(screen.getByTestId("mfa-restart"));
    expect(screen.getByTestId("login-password")).toHaveValue("");
  });
});

// --- MFA settings ---------------------------------------------------------------------

const SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const URI = "otpauth://totp/IOC%20Enricher:boss1?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

describe("MFA kurulum sayfası", () => {
  it("secret ve URI gösterir, kodla etkinleştirir, kurtarma kodlarını gösterir", async () => {
    responses.push(json({ enabled: false, pending: false, recovery_codes_left: 0 }));
    renderAs(STORED, <MfaSettingsPage />);
    await userEvent.click(await screen.findByTestId("mfa-start"));
    expect(screen.getByRole("alert")).toHaveTextContent("parolanızı");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    responses.push(json({ secret: SECRET, otpauth_uri: URI }));
    await userEvent.type(screen.getByTestId("mfa-setup-password"), "Correct-Horse-Battery-9");
    await userEvent.click(screen.getByTestId("mfa-start"));

    expect(await screen.findByTestId("mfa-secret")).toHaveTextContent("JBSW Y3DP EHPK 3PXP");
    expect(bodyOf(1)).toEqual({ password: "Correct-Horse-Battery-9" });
    expect(screen.queryByTestId("mfa-setup-password")).not.toBeInTheDocument();
    expect(screen.getByTestId("mfa-uri")).toHaveTextContent(URI);

    responses.push(json({ recovery_codes: ["aaaaa-bbbbb", "ccccc-ddddd"] }));
    await userEvent.type(screen.getByTestId("mfa-activate-code"), "123456");
    await userEvent.click(screen.getByTestId("mfa-activate"));

    const codes = await screen.findByTestId("mfa-recovery-codes");
    expect(within(codes).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "aaaaa-bbbbb", "ccccc-ddddd",
    ]);
    expect(bodyOf(2)).toEqual({ code: "123456" });
    expect(screen.queryByTestId("mfa-secret")).not.toBeInTheDocument();
    expect(screen.getByText(/yeniden giriş yapın/)).toBeInTheDocument();
  });

  it("şifreleme anahtarı yoksa anlaşılır hata gösterir", async () => {
    responses.push(json({ enabled: false, pending: false, recovery_codes_left: 0 }));
    renderAs(STORED, <MfaSettingsPage />);
    responses.push(problem("mfa-unavailable", 503, "İki aşamalı doğrulama bu sunucuda yapılandırılmamış (şifreleme anahtarı yok)."));
    await userEvent.type(await screen.findByTestId("mfa-setup-password"), "Correct-Horse-Battery-9");
    await userEvent.click(screen.getByTestId("mfa-start"));
    expect(await screen.findByRole("alert")).toHaveTextContent("yapılandırılmamış");
  });

  it("etkinken kapatma parola ve kod ister", async () => {
    responses.push(json({ enabled: true, pending: false, recovery_codes_left: 8 }));
    renderAs(STORED, <MfaSettingsPage />);
    expect(await screen.findByTestId("mfa-status")).toHaveTextContent("8 kurtarma kodu");
    responses.push(json({ enabled: false }));
    responses.push(json({ enabled: false, pending: false, recovery_codes_left: 0 }));
    await userEvent.type(screen.getByTestId("mfa-disable-password"), "Correct-Horse-Battery-9");
    await userEvent.type(screen.getByTestId("mfa-disable-code"), "654321");
    await userEvent.click(screen.getByTestId("mfa-disable"));
    expect(await screen.findByTestId("mfa-start")).toBeInTheDocument();
    expect(bodyOf(1)).toEqual({ password: "Correct-Horse-Battery-9", code: "654321" });
  });

  it("başlangıç yöneticisine ortam değişkenini anlatır, istek göndermez", async () => {
    responses.push(json({ enabled: false, pending: false, recovery_codes_left: 0 }));
    renderAs(BOOTSTRAP, <MfaSettingsPage />);
    expect(await screen.findByText(/IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET/)).toBeInTheDocument();
    expect(screen.queryByTestId("mfa-start")).not.toBeInTheDocument();
  });
});

// --- admin page -----------------------------------------------------------------------

describe("Kullanıcılar sayfası — yönetici güvenliği", () => {
  it("mfa-required alırsa kurulum sayfasına yönlendiren uyarı gösterir", async () => {
    responses.push(problem("mfa-required", 403, "Yönetici işlemleri için iki aşamalı doğrulama gerekli."));
    renderAs(STORED, <AdminUsersPage />);
    const notice = await screen.findByTestId("admin-mfa-required");
    expect(within(notice).getByRole("link", { name: /İki aşamalı doğrulamayı kur/ }))
      .toHaveAttribute("href", "/settings/mfa");
  });

  it("silme yalnızca onaydan sonra gönderilir", async () => {
    responses.push(json({ users: [adminUser({})] }));
    renderAs(BOOTSTRAP, <AdminUsersPage />);
    const row = await screen.findByTestId("admin-user-ayse");

    await userEvent.click(within(row).getByRole("button", { name: "Hesabı sil" }));
    const dialog = screen.getByRole("dialog", { name: /ayse hesabı silinsin mi/ });
    await userEvent.click(within(dialog).getByRole("button", { name: "Vazgeç" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    await userEvent.click(within(row).getByRole("button", { name: "Hesabı sil" }));
    responses.push(json({ deleted: true, id: 7 }));
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Kalıcı olarak sil" }));

    await waitFor(() => expect(screen.queryByTestId("admin-user-ayse")).not.toBeInTheDocument());
    const [url, init] = call(1);
    expect(url).toMatch(/\/api\/v1\/admin\/users\/7$/);
    expect(init.method).toBe("DELETE");
    expect(screen.getByTestId("admin-users-notice")).toHaveTextContent("ayse: hesap silindi.");
  });

  it("kendi hesabı için silme düğmesi kapalıdır", async () => {
    responses.push(json({ users: [adminUser({ id: 3, username: "boss1", role: "admin" })] }));
    renderAs(STORED, <AdminUsersPage />);
    const row = await screen.findByTestId("admin-user-boss1");
    expect(within(row).getByRole("button", { name: "Hesabı sil" })).toBeDisabled();
  });

  it("denetim kaydı istenince yüklenir ve sayfalanır", async () => {
    responses.push(json({ users: [] }));
    renderAs(BOOTSTRAP, <AdminUsersPage />);
    await screen.findByText("Henüz kayıtlı hesap yok.");
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const entry = (id: number, detail: string) => ({
      id, at: "2026-11-01T03:00:00Z", actor: "admin", actor_account_id: null,
      target_id: 7, action: "role", detail,
    });
    responses.push(json({ entries: [entry(30, "user->analyst")], total: 25, limit: 20, offset: 0 }));
    await userEvent.click(screen.getByRole("button", { name: "Denetim kaydını göster" }));
    const log = await screen.findByTestId("audit-log");
    expect(within(log).getByText("user->analyst")).toBeInTheDocument();
    expect(within(log).getByText("1–20 / 25")).toBeInTheDocument();
    expect(call(1)[0]).toMatch(/\/api\/v1\/admin\/audit\?limit=20&offset=0$/);

    responses.push(json({ entries: [entry(5, "analyst->user")], total: 25, limit: 20, offset: 20 }));
    await userEvent.click(within(log).getByRole("button", { name: "Sonraki" }));
    expect(await within(log).findByText("analyst->user")).toBeInTheDocument();
    expect(call(2)[0]).toMatch(/offset=20$/);
    expect(within(log).getByRole("button", { name: "Sonraki" })).toBeDisabled();
  });
});
