/**
 * Dashboard (design D, revised): search-first. A large search button opens
 * the command palette. It no longer repeats the shell: backend status lives in
 * the top bar, the server's own key count is meaningless in strict own-key
 * mode, and the quick-action cards duplicated the sidebar.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { CommandPaletteProvider } from "@/components/command/CommandPalette";
import { DashboardPage } from "@/pages/DashboardPage";

function renderDashboard(role = "user") {
  const auth: AuthContextValue = {
    status: "authenticated", user: { username: "ayse", role, email: "a@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => null,
  };
  return render(
    <MemoryRouter>
      <AuthContext.Provider value={auth}>
        <CommandPaletteProvider>
          <DashboardPage />
        </CommandPaletteProvider>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  sessionStorage.clear();
  vi.stubGlobal("fetch", vi.fn(async () => new Response(
    JSON.stringify({ status: "ok", service: "ioc-enricher", version: "2.0.0", providers_configured: 6, ai_enabled: true }),
    { status: 200, headers: { "content-type": "application/json" } },
  )));
});
afterEach(() => vi.unstubAllGlobals());

describe("dashboard", () => {
  it("opens the command palette from the search hero", async () => {
    renderDashboard();
    await userEvent.click(screen.getByRole("button", { name: "IOC ara (Ctrl K)" }));
    expect(screen.getByRole("dialog", { name: "Komut paleti" })).toBeInTheDocument();
  });

  it("speaks plainly to everyday users and technically to SOC members", () => {
    const { unmount } = renderDashboard("user");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Şüphelendiğin şeyi kontrol et");
    unmount();
    renderDashboard("analyst");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Bir göstergeyi araştırın");
  });

  it("does not repeat the shell: no backend tile, no server key count, no quick-action cards", async () => {
    renderDashboard("analyst");
    await screen.findByRole("region", { name: "Dikkat gerektirenler" });
    expect(screen.queryByRole("region", { name: "Backend" })).not.toBeInTheDocument();
    expect(screen.queryByText("Yapılandırılmış provider'lar")).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Hızlı işlemler" })).not.toBeInTheDocument();
    expect(screen.queryByText(/Frontend bundle/)).not.toBeInTheDocument();
  });
});
