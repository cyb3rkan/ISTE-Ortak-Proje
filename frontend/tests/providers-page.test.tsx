/**
 * Provider'lar page (spec 2026-11-10, option 2 = A + D): official logos,
 * score coefficients as a donut, active-sources summary, cards with what each
 * provider checks, and clickable status chips that open API Key'lerim at
 * that provider.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue, AuthUser } from "@/auth/authTypes";
import type { ProviderKey } from "@/auth/providerKeysApi";
import { AuthContext } from "@/auth/useAuth";
import { ActiveSourcesSummary } from "@/components/providers/ActiveSourcesSummary";
import { ProviderStatusGrid } from "@/components/providers/ProviderStatusGrid";
import { WeightDonut } from "@/components/providers/WeightDonut";
import { PROVIDER_WEIGHTS } from "@/lib/providerWeights";
import { ApiKeysPage } from "@/pages/ApiKeysPage";
import { ProvidersPage } from "@/pages/ProvidersPage";
import type { ProviderStatusDTO } from "@/types/api";

const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "greynoise", "zerobounce"] as const;
const NAMES: Record<string, string> = {
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", shodan: "Shodan",
  otx: "AlienVault OTX", greynoise: "GreyNoise", zerobounce: "ZeroBounce",
};
const SERVER: ProviderStatusDTO[] = IDS.map((id) => ({
  name: NAMES[id], enabled: true, configured: true, status: "ready", last_error: null,
}));
function key(provider: (typeof IDS)[number], status: ProviderKey["status"], last4: string | null = null): ProviderKey {
  return {
    provider, name: NAMES[provider], status, last4, updated_at: null,
    checked_at: status === "verified" ? new Date(Date.now() - 2 * 3_600_000).toISOString() : null,
    server_key_configured: false,
  };
}
const KEYS: ProviderKey[] = [
  key("virustotal", "verified", "a1b2"),
  key("abuseipdb", "verified", "9f3c"),
  key("shodan", "saved_unverified", "77de"),
  key("otx", "not_configured"),
  key("greynoise", "not_configured"),
  key("zerobounce", "not_configured"),
];

function wrap(ui: React.ReactNode, path = "/providers", user: AuthUser | null = null) {
  const auth: AuthContextValue = {
    status: user ? "authenticated" : "anonymous", user,
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
  };
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthContext.Provider value={auth}>{ui}</AuthContext.Provider>
    </MemoryRouter>,
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("score coefficients", () => {
  it("mirror the backend scoring envelope and add up to 100", () => {
    expect(PROVIDER_WEIGHTS).toEqual({
      virustotal: 35, abuseipdb: 25, otx: 15, shodan: 10, greynoise: 10, zerobounce: 5,
    });
  });

  it("draw a donut whose values are also written in the legend", () => {
    wrap(<WeightDonut />);
    expect(screen.getByRole("img", { name: /^Skor katsayıları:/ })).toHaveAccessibleName(
      "Skor katsayıları: VirusTotal 35, AbuseIPDB 25, AlienVault OTX 15, Shodan 10, GreyNoise 10, ZeroBounce 5",
    );
    const rows = within(screen.getByTestId("weight-legend")).getAllByRole("listitem");
    expect(rows.map((r) => r.textContent)).toEqual([
      "VirusTotal35%35", "AbuseIPDB25%25", "AlienVault OTX15%15", "Shodan10%10", "GreyNoise10%10", "ZeroBounce5%5",
    ]);
  });
});

describe("active sources summary", () => {
  it("counts verified keys and links the missing ones to API Key'lerim", () => {
    wrap(<ActiveSourcesSummary providers={SERVER} keys={KEYS} />);
    expect(screen.getByTestId("active-count")).toHaveTextContent("2 / 6 aktif kaynak");
    expect(screen.getByTestId("active-weight")).toHaveTextContent("60/100");
    expect(screen.getByRole("link", { name: "AlienVault OTX +15" })).toHaveAttribute(
      "href", "/settings/api-keys#provider-otx",
    );
    expect(screen.queryByRole("link", { name: /VirusTotal \+/ })).not.toBeInTheDocument();
  });
});

describe("provider cards with the user's keys", () => {
  it("show the official logo, coefficient and what the provider checks", () => {
    wrap(<ProviderStatusGrid providers={SERVER} keys={KEYS} />);
    const card = screen.getByRole("region", { name: "VirusTotal" });
    expect(within(card).getByRole("heading", { name: "VirusTotal" })).toBeInTheDocument();
    // Bundled asset: a file URL, or a data: URI for small files (both allowed by the CSP).
    expect(card.querySelector("img")?.getAttribute("src")).toMatch(/virustotal|^data:image\/svg\+xml/);
    expect(within(card).getByTestId("provider-weight")).toHaveTextContent("35");
    expect(within(card).getByText("Zararlı / şüpheli motor oranı")).toBeInTheDocument();
    expect(within(card).getByText(/••••a1b2/)).toBeInTheDocument();
  });

  it("make every status chip a link to that provider on API Key'lerim", () => {
    wrap(<ProviderStatusGrid providers={SERVER} keys={KEYS} />);
    const chip = (name: string) => within(screen.getByRole("region", { name })).getByTestId("provider-status-chip");
    expect(chip("VirusTotal")).toHaveTextContent("Aktif");
    expect(chip("Shodan")).toHaveTextContent("Doğrula");
    expect(chip("GreyNoise")).toHaveTextContent("Devre dışı · key ekle");
    for (const id of ["virustotal", "shodan", "greynoise"]) {
      expect(chip(NAMES[id])).toHaveAttribute("href", `/settings/api-keys#provider-${id}`);
    }
  });

  it("link every provider to its 'Key nasıl alınır?' page, like API Key'lerim", () => {
    wrap(<ProviderStatusGrid providers={SERVER} keys={KEYS} />);
    for (const id of IDS) {
      const card = screen.getByRole("region", { name: NAMES[id] });
      expect(within(card).getByRole("link", { name: /Key nasıl alınır/ })).toHaveAttribute(
        "href", `/settings/api-keys/guides/${id}`,
      );
    }
  });

  it("call a verified key verified even without a check time", () => {
    wrap(<ProviderStatusGrid providers={SERVER} keys={[{ ...KEYS[0], checked_at: null }]} />);
    const vt = screen.getByRole("region", { name: "VirusTotal" });
    expect(within(vt).getByText(/••••a1b2/)).toHaveTextContent("••••a1b2 · doğrulandı");
    const shodan = screen.getByRole("region", { name: "Shodan" });
    expect(within(shodan).queryByText(/••••/)).not.toBeInTheDocument(); // no key in this list
  });
});

describe("provider cards without user keys (server status)", () => {
  it("keep the server badges, now as links", () => {
    wrap(
      <ProviderStatusGrid
        providers={[
          { name: "VirusTotal", configured: true, enabled: true, status: "ready", last_error: null },
          { name: "Shodan", configured: false, enabled: false, status: "disabled", last_error: "<b>x</b> refused" },
        ]}
      />,
    );
    expect(screen.getByTestId("badge-configured").closest("a")).toHaveAttribute("href", "/settings/api-keys#provider-virustotal");
    expect(screen.getByTestId("badge-disabled").closest("a")).toHaveAttribute("href", "/settings/api-keys#provider-shodan");
    expect(screen.getByText(/refused/)).toHaveTextContent("<b>x</b> refused");
  });

  it("render a provider the catalogue does not know without a logo", () => {
    wrap(<ProviderStatusGrid providers={[{ name: "NewIntel", configured: true, enabled: true, status: "ready" }]} />);
    const card = screen.getByRole("region", { name: "NewIntel" });
    expect(card.querySelector("img")).toBeNull();
    expect(within(card).getByText("N")).toBeInTheDocument();
    expect(within(card).queryByTestId("provider-weight")).not.toBeInTheDocument();
  });
});

describe("ProvidersPage", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      const body = String(url).includes("/me/provider-keys")
        ? { encryption_configured: true, keys: KEYS }
        : { providers: SERVER, ai_enabled: true };
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    }));
  });

  it("uses the signed-in user's own key states", async () => {
    wrap(<ProvidersPage />, "/providers", { username: "ayse", role: "analyst", email: "a@example.com", email_verified: true });
    await waitFor(() => expect(screen.getByTestId("active-count")).toHaveTextContent("2 / 6"));
    expect(within(screen.getByRole("region", { name: "Shodan" })).getByTestId("provider-status-chip")).toHaveTextContent("Doğrula");
  });
});

describe("API Key'lerim opened at a provider", () => {
  it("scrolls to and focuses the provider from the link", async () => {
    const scroll = vi.fn();
    Element.prototype.scrollIntoView = scroll;
    vi.stubGlobal("fetch", vi.fn(async () => new Response(
      JSON.stringify({ encryption_configured: true, keys: KEYS }),
      { status: 200, headers: { "content-type": "application/json" } },
    )));
    wrap(<ApiKeysPage />, "/settings/api-keys#provider-shodan", { username: "ayse", role: "user", email: "a@example.com", email_verified: true });
    const item = await screen.findByTestId("provider-key-shodan");
    expect(item).toHaveAttribute("id", "provider-shodan");
    await waitFor(() => expect(scroll).toHaveBeenCalled());
    expect(scroll.mock.contexts[0]).toBe(item);
    expect(item).toHaveFocus();
  });
});
