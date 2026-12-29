/**
 * Strict own-key mode in the UI.
 *
 * The server refuses an analysis without a verified provider key
 * (403 `provider-key-required`); the UI says so before the user tries:
 *  - no verified key → a notice with a link to "API Key'lerim", submit disabled;
 *  - verified keys → which providers the analysis will use (others are skipped);
 *  - the bootstrap admin (no stored account) and a server without key
 *    encryption get their own explanation, submit disabled;
 *  - outside JWT mode nothing is checked or blocked.
 * The 403 itself is shown in Turkish by `describeError`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

const authMode = vi.hoisted(() => ({ value: "jwt" as "jwt" | "disabled" }));
vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return {
    ...actual,
    config: new Proxy(actual.config, {
      get: (target, prop) => (prop === "authMode" ? authMode.value : Reflect.get(target, prop)),
    }),
  };
});

import type { AuthContextValue, AuthUser } from "@/auth/authTypes";
import type { ProviderKey } from "@/auth/providerKeysApi";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { ApiError, describeError, isProviderKeyRequired } from "@/lib/api";
import { AnalyzePage } from "@/pages/AnalyzePage";

const STORED: AuthUser = { username: "ayse", role: "user", email: "ayse@example.com", email_verified: true };
const BOOTSTRAP: AuthUser = { username: "admin", role: "admin" };

const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"] as const;
const NAMES: Record<string, string> = {
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", shodan: "Shodan",
  otx: "AlienVault OTX", crowdsec: "CrowdSec", zerobounce: "ZeroBounce",
};

function keys(statuses: Partial<Record<string, ProviderKey["status"]>> = {}, encryption = true) {
  return {
    encryption_configured: encryption,
    keys: IDS.map((provider) => ({
      provider, name: NAMES[provider], status: statuses[provider] ?? "not_configured",
      last4: null, updated_at: null, checked_at: null, server_key_configured: true,
    })),
  };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": status >= 400 ? "application/problem+json" : "application/json" },
  });
}

function authAs(account: AuthUser): AuthContextValue {
  return {
    status: "authenticated", user: account,
    login: async () => undefined, logout: async () => undefined,
    getAccessToken: () => "test-token",
  };
}

const fetchMock = vi.fn();

function routes(keyList: () => Response) {
  fetchMock.mockImplementation(async (url: string) => {
    if (String(url).includes("/me/provider-keys")) return keyList();
    if (String(url).includes("/enrich")) return json({ detail: "unexpected" }, 500);
    throw new Error(`unexpected request: ${String(url)}`);
  });
}

function calls(fragment: string): number {
  return fetchMock.mock.calls.filter(([url]) => String(url).includes(fragment)).length;
}

function renderPage(account: AuthUser = STORED) {
  return render(
    <MemoryRouter>
      <AuthContext.Provider value={authAs(account)}>
        <AnalyzePage />
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  authMode.value = "jwt";
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  setAccessToken("test-token");
});

afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
});

describe("ProviderKeyGate on the analysis page", () => {
  it("blocks the analysis without a verified key and links to API Key'lerim", async () => {
    routes(() => json(keys()));
    renderPage();

    const gate = await screen.findByTestId("provider-key-gate");
    expect(gate).toHaveTextContent(/doğrulanmış bir provider API key'i gerekli/);
    expect(screen.getByRole("link", { name: /API Key'lerim/ })).toHaveAttribute("href", "/settings/api-keys");
    const submit = screen.getByTestId("enrich-submit");
    expect(submit).toBeDisabled();
    expect(submit).toHaveAttribute("aria-describedby", gate.id);

    await userEvent.type(screen.getByTestId("enrich-ioc"), "8.8.8.8");
    await userEvent.click(submit);
    expect(calls("/enrich")).toBe(0);
  });

  it("asks to verify keys that were saved but not verified", async () => {
    routes(() => json(keys({ virustotal: "saved_unverified", abuseipdb: "invalid" })));
    renderPage();
    expect(await screen.findByTestId("provider-key-gate")).toHaveTextContent(/doğrulayın/);
    expect(screen.getByTestId("enrich-submit")).toBeDisabled();
  });

  it("allows the analysis with a verified key and names the providers used", async () => {
    routes(() => json(keys({ virustotal: "verified", otx: "verified", shodan: "saved_unverified" })));
    renderPage();

    const ready = await screen.findByTestId("provider-key-gate-ready");
    expect(ready).toHaveTextContent("VirusTotal");
    expect(ready).toHaveTextContent("AlienVault OTX");
    expect(ready).not.toHaveTextContent("Shodan");
    expect(ready).toHaveTextContent(/atlanır/);
    expect(screen.queryByTestId("provider-key-gate")).not.toBeInTheDocument();
    expect(screen.getByTestId("enrich-submit")).toBeEnabled();
  });

  it("tells the bootstrap admin to use a registered account, without a request", async () => {
    routes(() => json(keys()));
    renderPage(BOOTSTRAP);
    expect(await screen.findByTestId("provider-key-gate")).toHaveTextContent(/kayıtlı bir hesap.*Sistem Yöneticisi provider key saklayamaz/);
    expect(screen.getByTestId("enrich-submit")).toBeDisabled();
    expect(calls("/me/provider-keys")).toBe(0);
  });

  it("explains a server without key encryption", async () => {
    routes(() => json(keys({}, false)));
    renderPage();
    expect(await screen.findByTestId("provider-key-gate")).toHaveTextContent(/şifreleme yapılandırılmamış/);
    expect(screen.getByTestId("enrich-submit")).toBeDisabled();
  });

  it("does not block when the key list cannot be read (the server still decides)", async () => {
    routes(() => json({ type: "https://errors.ioc-enricher.local/internal", title: "Error", status: 500, detail: "x" }, 500));
    renderPage();
    expect(await screen.findByTestId("provider-key-gate-error")).toBeInTheDocument();
    expect(screen.getByTestId("enrich-submit")).toBeEnabled();
  });

  it("checks nothing outside JWT mode", async () => {
    authMode.value = "disabled";
    routes(() => json(keys()));
    renderPage();
    expect(screen.getByTestId("enrich-submit")).toBeEnabled();
    expect(screen.queryByTestId("provider-key-gate")).not.toBeInTheDocument();
    await waitFor(() => expect(calls("/me/provider-keys")).toBe(0));
  });
});

describe("403 provider-key-required", () => {
  const problem = (detail?: string) => ({
    type: "https://errors.ioc-enricher.local/provider-key-required",
    title: "Provider key gerekli", status: 403, detail: detail ?? "",
  });

  it("is recognised by its problem type", () => {
    expect(isProviderKeyRequired(new ApiError("x", 403, problem("x")))).toBe(true);
    expect(isProviderKeyRequired(new ApiError("x", 403, { ...problem("x"), type: "https://errors.ioc-enricher.local/authentication-forbidden" }))).toBe(false);
    expect(isProviderKeyRequired(new Error("x"))).toBe(false);
  });

  it("is described in Turkish, with the server's explanation when present", () => {
    const own = "Analiz için kayıtlı bir hesapla giriş yapıp API Key'lerim sayfasından doğrulanmış bir provider key'i ekleyin.";
    expect(describeError(new ApiError(own, 403, problem(own)))).toBe(own);
    expect(describeError(new ApiError("Forbidden", 403, problem()))).toMatch(/doğrulanmış bir provider API key'i gerekli/);
  });
});
