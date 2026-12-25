/**
 * Dashboard (design D): search-first. A large search button opens the
 * command palette; status tiles summarise backend, providers and AI. The old
 * developer notes ("Frontend bundle …") are gone — they were not for users.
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

function renderDashboard() {
  const auth: AuthContextValue = {
    status: "authenticated", user: { username: "ayse", role: "user", email: "a@example.com", email_verified: true },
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

  it("summarises backend, providers and AI", async () => {
    renderDashboard();
    expect(await screen.findByText("6")).toHaveClass("text-grad-indigo");
    expect(screen.getByText(/v2\.0\.0/)).toBeInTheDocument();
    expect(screen.getByText("AI etkin")).toBeInTheDocument();
  });

  it("no longer shows developer notes", async () => {
    renderDashboard();
    await screen.findByText("6");
    expect(screen.queryByText(/Frontend bundle/)).not.toBeInTheDocument();
  });
});
