/**
 * Arriving at /analyze from the command palette (`state.intent`).
 *
 *  - The indicator is pre-filled and analysed exactly once — React
 *    StrictMode runs effects twice in development, and a second POST would
 *    spend a second IOC unit of the user's quota.
 *  - When the provider-key gate blocks the analysis nothing is sent; the
 *    field is still pre-filled so the user sees what was asked.
 *  - The intent is consumed: it is removed from the history entry so a
 *    reload or "back" does not run it again.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { StrictMode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { AnalyzePage } from "@/pages/AnalyzePage";

const FIXTURES = JSON.parse(
  readFileSync(resolve(process.cwd(), "e2e/fixtures/scoring-dtos.json"), "utf-8"),
) as Record<string, unknown>;

const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "greynoise", "zerobounce"];
function keyList(verified: boolean) {
  return {
    encryption_configured: true,
    keys: IDS.map((provider, i) => ({
      provider, name: provider, status: verified && i === 0 ? "verified" : "not_configured",
      last4: null, updated_at: null, checked_at: null, server_key_configured: true,
    })),
  };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

const fetchMock = vi.fn();
function routes(verified: boolean) {
  fetchMock.mockImplementation(async (url: string) => {
    if (String(url).includes("/me/provider-keys")) return json(keyList(verified));
    if (String(url).includes("/enrich")) return json(FIXTURES.tor);
    throw new Error(`unexpected request: ${String(url)}`);
  });
}
function enrichCalls() {
  return fetchMock.mock.calls.filter(([url]) => String(url).includes("/enrich"));
}

function Where() {
  const location = useLocation();
  return <output data-testid="state">{JSON.stringify(location.state ?? null)}</output>;
}

function renderWithIntent(ioc: string) {
  const auth: AuthContextValue = {
    status: "authenticated",
    user: { username: "ayse", role: "analyst", email: "a@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
  };
  return render(
    <StrictMode>
      <MemoryRouter initialEntries={[{ pathname: "/analyze", state: { intent: { ioc, autorun: true } } }]}>
        <AuthContext.Provider value={auth}>
          <Routes>
            <Route path="/analyze" element={<><AnalyzePage /><Where /></>} />
          </Routes>
        </AuthContext.Provider>
      </MemoryRouter>
    </StrictMode>,
  );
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

describe("analysis intent from the command palette", () => {
  it("pre-fills and analyses exactly once, then forgets the intent", async () => {
    routes(true);
    renderWithIntent("8.8.8.8");
    await waitFor(() => expect(enrichCalls()).toHaveLength(1));
    const body = JSON.parse(String((enrichCalls()[0][1] as RequestInit).body));
    expect(body).toMatchObject({ ioc: "8.8.8.8", ioc_type: "auto", use_cache: true });
    expect(screen.getByTestId("enrich-ioc")).toHaveValue("8.8.8.8");
    await waitFor(() => expect(screen.getByTestId("state")).toHaveTextContent("null"));
    // Give any stray second effect a chance to fire.
    await new Promise((r) => setTimeout(r, 50));
    expect(enrichCalls()).toHaveLength(1);
  });

  it("sends nothing when the provider-key gate blocks, but keeps the indicator", async () => {
    routes(false);
    renderWithIntent("evil.example");
    expect(await screen.findByTestId("provider-key-gate")).toBeInTheDocument();
    expect(screen.getByTestId("enrich-ioc")).toHaveValue("evil.example");
    await waitFor(() => expect(screen.getByTestId("state")).toHaveTextContent("null"));
    expect(enrichCalls()).toHaveLength(0);
  });
});
