/**
 * Role-aware dashboard: the search hero and status tiles are shared; below
 * them each role gets what it needs — everyday users their recent analyses,
 * SOC members the tab's high / critical results, admins also pending role
 * requests (fetched only for admins; the server enforces the role anyway).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { CommandPaletteProvider } from "@/components/command/CommandPalette";
import { analysisLogKey } from "@/lib/analysisLog";
import { pushRecent } from "@/lib/recentAnalyses";
import { DashboardPage } from "@/pages/DashboardPage";

const fetchMock = vi.fn();
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

function Where() {
  const location = useLocation();
  return <output data-testid="where">{`${location.pathname} ${JSON.stringify(location.state ?? null)}`}</output>;
}

function renderAs(role: string) {
  const auth: AuthContextValue = {
    status: "authenticated", user: { username: "ayse", role, email: "a@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
  };
  return render(
    <MemoryRouter initialEntries={["/"]}>
      <AuthContext.Provider value={auth}>
        <CommandPaletteProvider>
          <Routes>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/analyze" element={<Where />} />
          </Routes>
        </CommandPaletteProvider>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  sessionStorage.clear();
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (url: string) => {
    if (String(url).includes("/admin/users")) {
      return json({ users: [
        { id: 1, username: "a", email: "a@x", role: "user", is_active: true, email_verified: true, mfa_enabled: false, requested_role: "analyst", created_at: "2026-11-01T00:00:00Z", last_login_at: null },
        { id: 2, username: "b", email: "b@x", role: "user", is_active: true, email_verified: true, mfa_enabled: false, requested_role: "analyst", created_at: "2026-11-01T00:00:00Z", last_login_at: null },
        { id: 3, username: "c", email: "c@x", role: "analyst", is_active: true, email_verified: true, mfa_enabled: false, requested_role: null, created_at: "2026-11-01T00:00:00Z", last_login_at: null },
      ] });
    }
    return json({ status: "ok", service: "ioc-enricher", version: "2.0.0", providers_configured: 6, ai_enabled: true });
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

const adminCalls = () => fetchMock.mock.calls.filter(([u]) => String(u).includes("/admin/users"));

describe("everyday user", () => {
  it("sees their recent analyses and can open one again", async () => {
    pushRecent("ayse", { ioc: "evil.example", iocType: "domain", level: "HIGH", score: 70, at: Date.now() });
    renderAs("user");
    const recent = await screen.findByRole("region", { name: "Son analizlerim" });
    await userEvent.click(within(recent).getByRole("button", { name: "Yeniden analiz et: evil.example" }));
    expect(screen.getByTestId("where")).toHaveTextContent('/analyze {"intent":{"ioc":"evil.example","autorun":true}}');
  });

  it("does not get SOC or admin sections", async () => {
    renderAs("user");
    await screen.findByRole("region", { name: "Son analizlerim" });
    expect(screen.queryByRole("region", { name: "Dikkat gerektirenler" })).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Yönetim" })).not.toBeInTheDocument();
    expect(adminCalls()).toHaveLength(0);
  });
});

describe("SOC member", () => {
  it("sees this tab's high and critical results, newest first", async () => {
    const now = Date.now();
    sessionStorage.setItem(analysisLogKey("ayse"), JSON.stringify({
      counts: { analyses: 3, hits: 0, saved: 0 },
      entries: [
        { ioc: "old-critical.example", fromCache: false, writtenAt: now - 7_200_000, level: "CRITICAL", runId: null, runAt: null },
        { ioc: "low.example", fromCache: false, writtenAt: now - 3_600_000, level: "LOW", runId: null, runAt: null },
        { ioc: "new-high.example", fromCache: false, writtenAt: now - 60_000, level: "HIGH", runId: null, runAt: null },
      ],
    }));
    renderAs("analyst");
    const card = await screen.findByRole("region", { name: "Dikkat gerektirenler" });
    expect(within(card).getAllByTestId("attention-row").map((r) => r.getAttribute("data-ioc"))).toEqual([
      "new-high.example", "old-critical.example",
    ]);
    expect(screen.queryByRole("region", { name: "Yönetim" })).not.toBeInTheDocument();
    expect(adminCalls()).toHaveLength(0);
  });

  it("says so when nothing needs attention", async () => {
    renderAs("analyst");
    const card = await screen.findByRole("region", { name: "Dikkat gerektirenler" });
    expect(card).toHaveTextContent("yüksek riskli sonuç yok");
  });
});

describe("admin", () => {
  it("also sees pending role requests with a link to Kullanıcılar", async () => {
    renderAs("admin");
    const card = await screen.findByRole("region", { name: "Yönetim" });
    await waitFor(() => expect(within(card).getByTestId("pending-role-requests")).toHaveTextContent("2 rol talebi onay bekliyor"));
    expect(within(card).getByRole("link", { name: /Kullanıcılar/ })).toHaveAttribute("href", "/admin/users");
    expect(screen.getByRole("region", { name: "Dikkat gerektirenler" })).toBeInTheDocument();
  });
});
