/**
 * "Hesabım" (`/settings/account`) — self-service account page, jwt mode.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider, createMemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import { App } from "@/App";
import { clearAccessToken, getAccessToken } from "@/auth/tokenStore";

const PW = "Kirmizi.Elma!Agac9";
const NEW_PW = "Deniz-Kenari.Kahve42";

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function problem(code: string, status: number, detail: string): Response {
  return new Response(
    JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}

type Handler = (url: string, init: RequestInit) => Response | undefined;

function setup(user: Record<string, unknown>, handler: Handler = () => undefined) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    const custom = handler(url, init);
    if (custom) return custom;
    if (url.endsWith("/auth/refresh")) {
      return json({ access_token: "old-token", token_type: "bearer", expires_in: 900, user });
    }
    if (url.endsWith("/auth/me")) return json(user);
    if (url.endsWith("/auth/logout")) return json({ logged_out: true });
    if (url.endsWith("/health")) return json({ status: "ok" });
    return json({ detail: "not mocked" }, 503);
  });
  vi.stubGlobal("fetch", fetchMock);
  const router = createMemoryRouter([{ path: "*", element: <App /> }], { initialEntries: ["/settings/account"] });
  render(<RouterProvider router={router} />);
  return { fetchMock, router };
}

function bodyOf(fetchMock: ReturnType<typeof vi.fn>, suffix: string): Record<string, unknown> {
  const call = fetchMock.mock.calls.find((c) => String(c[0]).endsWith(suffix));
  return JSON.parse(String((call?.[1] as RequestInit).body));
}

const USER = { username: "ayse", role: "user", email: "ayse@example.com", email_verified: true };

describe("AccountSettingsPage", () => {
  beforeEach(() => clearAccessToken());
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    clearAccessToken();
  });

  it("shows the account and its role", async () => {
    setup(USER);
    expect(await screen.findByTestId("account-identity")).toHaveTextContent(/ayse.*Normal Kullanıcı/);
    expect(screen.getByTestId("account-delete")).toBeInTheDocument();
  });

  it("changes the password and keeps this device signed in with the new token", async () => {
    const { fetchMock } = setup(USER, (url) =>
      url.endsWith("/me/password")
        ? json({ access_token: "new-token", token_type: "bearer", expires_in: 900, user: USER })
        : undefined,
    );
    const u = userEvent.setup();
    await screen.findByTestId("account-password");
    await u.type(screen.getByTestId("account-current-password"), PW);
    await u.type(screen.getByTestId("account-new-password"), NEW_PW);
    await u.type(screen.getByTestId("account-new-password-confirm"), NEW_PW);
    await u.click(screen.getByTestId("account-password-submit"));
    expect(await screen.findByTestId("account-password-result")).toHaveTextContent(/değiştirildi/);
    expect(getAccessToken()).toBe("new-token");
    expect(bodyOf(fetchMock, "/me/password")).toEqual({ current_password: PW, new_password: NEW_PW });
    expect(screen.getByTestId("account-current-password")).toHaveValue("");
  });

  it("refuses a weak new password before calling the server", async () => {
    const { fetchMock } = setup(USER);
    const u = userEvent.setup();
    await screen.findByTestId("account-password");
    await u.type(screen.getByTestId("account-current-password"), PW);
    await u.type(screen.getByTestId("account-new-password"), "kisa");
    await u.type(screen.getByTestId("account-new-password-confirm"), "kisa");
    await u.click(screen.getByTestId("account-password-submit"));
    expect(await screen.findByTestId("account-password-result")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some((c) => String(c[0]).endsWith("/me/password"))).toBe(false);
  });

  it("shows why the server refused the new password (e.g. a common password)", async () => {
    setup(USER, (url) =>
      url.endsWith("/me/password")
        ? new Response(JSON.stringify({
            type: "https://errors.ioc-enricher.local/request-validation", title: "x", status: 422,
            detail: "Bir veya daha fazla alan doğrulamadan geçemedi.",
            errors: [{ loc: ["body", "new_password"], type: "value_error",
              msg: "Value error, bu parola sızdırılmış parola listelerinde yaygın olarak geçiyor" }],
          }), { status: 422, headers: { "content-type": "application/problem+json" } })
        : undefined,
    );
    const u = userEvent.setup();
    await screen.findByTestId("account-password");
    await u.type(screen.getByTestId("account-current-password"), PW);
    await u.type(screen.getByTestId("account-new-password"), NEW_PW);
    await u.type(screen.getByTestId("account-new-password-confirm"), NEW_PW);
    await u.click(screen.getByTestId("account-password-submit"));
    expect(await screen.findByTestId("account-password-result")).toHaveTextContent(/yaygın olarak geçiyor/);
  });

  it("shows a wrong current password as an error, not a lost session", async () => {
    setup(USER, (url) =>
      url.endsWith("/me/password") ? problem("invalid-current-password", 403, "Mevcut parola hatalı.") : undefined,
    );
    const u = userEvent.setup();
    await screen.findByTestId("account-password");
    await u.type(screen.getByTestId("account-current-password"), "yanlis-parola-1");
    await u.type(screen.getByTestId("account-new-password"), NEW_PW);
    await u.type(screen.getByTestId("account-new-password-confirm"), NEW_PW);
    await u.click(screen.getByTestId("account-password-submit"));
    expect(await screen.findByTestId("account-password-result")).toBeInTheDocument();
    expect(screen.getByTestId("account-identity")).toBeInTheDocument();
  });

  it("changes the e-mail in two steps: request, then the code", async () => {
    const { fetchMock } = setup(USER, (url) => {
      if (url.endsWith("/me/email")) return json({ status: "accepted" }, 202);
      if (url.endsWith("/me/email/confirm")) return json({ done: true });
      return undefined;
    });
    const u = userEvent.setup();
    await screen.findByTestId("account-email");
    await u.type(screen.getByTestId("account-new-email"), "yeni@example.com");
    await u.type(screen.getByTestId("account-email-password"), PW);
    await u.click(screen.getByTestId("account-email-submit"));
    expect(await screen.findByTestId("account-email-result")).toHaveTextContent(/kod gönderildi/);
    await u.type(screen.getByTestId("account-email-code"), "12ab345678");
    expect(screen.getByTestId("account-email-code")).toHaveValue("12345678");
    await u.click(screen.getByTestId("account-email-confirm"));
    await waitFor(() => expect(screen.getByTestId("account-email-result")).toHaveTextContent(/değiştirildi/));
    expect(bodyOf(fetchMock, "/me/email/confirm")).toEqual({ code: "12345678" });
  });

  it("signs out everywhere after a confirmation and goes to /login", async () => {
    const { fetchMock, router } = setup(USER, (url) =>
      url.endsWith("/me/sessions/revoke") ? json({ done: true }) : undefined,
    );
    const u = userEvent.setup();
    await u.click(await screen.findByTestId("account-sessions-revoke"));
    expect(fetchMock.mock.calls.some((c) => String(c[0]).endsWith("/me/sessions/revoke"))).toBe(false);
    await u.click(screen.getByTestId("account-sessions-confirm"));
    await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
    expect(getAccessToken()).toBeNull();
  });

  it("deletes the account only with the password and the confirmation box", async () => {
    const { fetchMock, router } = setup(USER, (url) => (url.endsWith("/api/v1/me") ? json({ done: true }) : undefined));
    const u = userEvent.setup();
    await screen.findByTestId("account-delete");
    await u.click(screen.getByTestId("account-delete-submit"));
    expect(await screen.findByTestId("account-delete-error")).toBeInTheDocument();
    await u.type(screen.getByTestId("account-delete-password"), PW);
    await u.click(screen.getByTestId("account-delete-understood"));
    await u.click(screen.getByTestId("account-delete-submit"));
    await waitFor(() => expect(router.state.location.pathname).toBe("/login"));
    expect(bodyOf(fetchMock, "/api/v1/me")).toEqual({ current_password: PW });
  });

  it("an admin sees no delete form", async () => {
    setup({ ...USER, role: "admin" });
    expect(await screen.findByTestId("account-delete-admin-note")).toHaveTextContent("önce Sistem Yöneticisinin rolünüzü değiştirmesi gerekir");
    expect(screen.queryByTestId("account-delete")).not.toBeInTheDocument();
  });

  it("the env bootstrap admin (no e-mail) gets an explanation", async () => {
    setup({ username: "root", role: "admin" });
    expect(await screen.findByText(/ortam değişkenleriyle yönetiliyor/)).toBeInTheDocument();
    expect(screen.queryByTestId("account-password")).not.toBeInTheDocument();
  });
});
