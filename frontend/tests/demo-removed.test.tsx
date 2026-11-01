/**
 * The mock `/demo` prototype has been removed — `VITE_AUTH_MODE=jwt`.
 *
 *  - Every former `/demo/*` path is an ordinary unknown path: the real 404
 *    page inside the real app shell, no mock demo region.
 *  - Real routes keep the AuthProvider silent refresh and the ProtectedRoute
 *    gate (moved here from the former demo isolation test).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import { RouterProvider, createMemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import { App } from "@/App";
import { clearAccessToken, getAccessToken } from "@/auth/tokenStore";

const FORMER_DEMO_PATHS = [
  "/demo",
  "/demo/login",
  "/demo/signup",
  "/demo/dashboard",
  "/demo/api-keys",
  "/demo/api-keys/guides/shodan",
  "/demo/admin/users",
];

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderApp(path: string) {
  const router = createMemoryRouter([{ path: "*", element: <App /> }], {
    initialEntries: [path],
  });
  render(<RouterProvider router={router} />);
  return router;
}

function requestedUrls(fetchMock: ReturnType<typeof vi.fn>): string[] {
  return fetchMock.mock.calls.map((call) => String(call[0]));
}

describe("/demo kaldırıldı — gerçek uygulama", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    fetchMock.mockImplementation(async () => jsonResponse({ detail: "unauthorized" }, 401));
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    clearAccessToken();
  });

  it.each(FORMER_DEMO_PATHS)("%s gerçek kabukta 404 sayfasını gösterir", async (path) => {
    renderApp(path);
    expect(await screen.findByText("404")).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
    expect(screen.queryByRole("region", { name: /demo prototipi/i })).not.toBeInTheDocument();
  });

  it("korumalı rota sessiz yenileme dener ve oturum yoksa /login'e yönlendirir", async () => {
    renderApp("/analyze");
    expect(await screen.findByTestId("login-username")).toBeInTheDocument();
    expect(requestedUrls(fetchMock).some((u) => u.endsWith("/api/v1/auth/refresh"))).toBe(true);
  });

  it("oturum yenilenebiliyorsa korumalı rota açılır ve Topbar kullanıcıyı gösterir", async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/auth/refresh")) {
        return jsonResponse({
          access_token: "refreshed-token",
          token_type: "bearer",
          expires_in: 900,
          user: { username: "analist", role: "analyst" },
        });
      }
      if (url.endsWith("/auth/me")) return jsonResponse({ username: "analist", role: "analyst" });
      return jsonResponse({ detail: "not mocked" }, 503);
    });

    renderApp("/cache");
    const header = await screen.findByRole("banner");
    await waitFor(() => expect(within(header).getByText("analist")).toBeInTheDocument());
    expect(getAccessToken()).toBe("refreshed-token");
    expect(within(header).getByRole("button", { name: /çıkış yap/i })).toBeInTheDocument();
  });
});
