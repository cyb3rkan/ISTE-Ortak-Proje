/**
 * API Key'lerim, variant 1 (B + C): status-grouped provider list with a
 * summary on the left, the selected provider's detail on the right.
 * Key handling itself (send once, clear, never show) is covered by
 * provider-keys.test.tsx.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import type { ProviderKey } from "@/auth/providerKeysApi";
import { AuthContext } from "@/auth/useAuth";
import { ApiKeysPage } from "@/pages/ApiKeysPage";

const NAMES: Record<string, string> = {
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", shodan: "Shodan",
  otx: "AlienVault OTX", crowdsec: "CrowdSec", zerobounce: "ZeroBounce",
};
function key(provider: string, status: ProviderKey["status"], last4: string | null = null): ProviderKey {
  return {
    provider: provider as ProviderKey["provider"], name: NAMES[provider], status, last4,
    updated_at: null, checked_at: null, server_key_configured: false,
  };
}
const KEYS = [
  key("virustotal", "verified", "a1b2"),
  key("abuseipdb", "verified", "9f3c"),
  key("shodan", "rate_limited", "77de"),
  key("otx", "saved_unverified", "c0de"),
  key("crowdsec", "not_configured"),
  key("zerobounce", "not_configured"),
];

function renderPage(keys: ProviderKey[] = KEYS, path = "/settings/api-keys") {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(
    JSON.stringify({ encryption_configured: true, keys }),
    { status: 200, headers: { "content-type": "application/json" } },
  )));
  const auth: AuthContextValue = {
    status: "authenticated", user: { username: "ayse", role: "user", email: "a@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
  };
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthContext.Provider value={auth}>
        <ApiKeysPage />
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

const nav = () => screen.getByRole("navigation", { name: "Provider key'leri" });
const navButton = (name: string) => within(nav()).getByRole("button", { name: new RegExp(`^${name}`) });

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
});
afterEach(() => vi.unstubAllGlobals());

describe("grouped provider list", () => {
  it("summarises the keys and groups providers: needs attention, active, addable", async () => {
    renderPage();
    await screen.findByRole("navigation", { name: "Provider key'leri" });
    expect(within(nav()).getByTestId("api-keys-summary")).toHaveTextContent("2 / 6 key doğrulandı");
    expect(within(nav()).getByTestId("api-keys-summary")).toHaveTextContent("60/100");
    expect(within(nav()).getByTestId("api-keys-summary")).toHaveTextContent("2 key ilgi bekliyor");
    const groups = within(nav()).getAllByTestId("api-keys-group");
    expect(groups.map((g) => within(g).getByRole("heading").textContent)).toEqual([
      "İlgi bekliyor · 2", "Aktif · 2", "Eklenebilir — kapsamını artır · 2",
    ]);
    expect(within(groups[0]).getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual([
      "Shodan — Rate limit", "AlienVault OTX — Kayıtlı · doğrulanmadı",
    ]);
  });

  it("opens with the first provider that needs attention", async () => {
    renderPage();
    const detail = await screen.findByTestId("provider-key-shodan");
    expect(within(detail).getByRole("heading", { name: "Shodan" })).toBeInTheDocument();
    expect(navButton("Shodan")).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByTestId("provider-key-virustotal")).not.toBeInTheDocument();
  });

  it("opens with the first addable provider when nothing needs attention", async () => {
    renderPage(KEYS.map((k) => (["shodan", "otx"].includes(k.provider) ? key(k.provider, "verified", "1111") : k)));
    expect(await screen.findByTestId("provider-key-crowdsec")).toBeInTheDocument();
  });

  it("shows the chosen provider and forgets an unsaved key when switching", async () => {
    renderPage();
    await screen.findByTestId("provider-key-shodan");
    await userEvent.click(navButton("CrowdSec"));
    const gn = screen.getByTestId("provider-key-crowdsec");
    await userEvent.type(within(gn).getByLabelText("API key"), "gn-0123456789abcdef");
    await userEvent.click(navButton("ZeroBounce"));
    await userEvent.click(navButton("CrowdSec"));
    expect(within(screen.getByTestId("provider-key-crowdsec")).getByLabelText("API key")).toHaveValue("");
  });
});

describe("provider detail", () => {
  it("shows the logo, coefficient, what it checks and the security notes", async () => {
    renderPage();
    await screen.findByTestId("provider-key-shodan");
    await userEvent.click(navButton("CrowdSec"));
    const gn = screen.getByTestId("provider-key-crowdsec");
    expect(gn.querySelector("img")).not.toBeNull();
    expect(gn).toHaveTextContent("+10 puan");
    expect(within(gn).getByText("Bilinen zararsız servis (false positive)")).toBeInTheDocument();
    expect(within(gn).getByTestId("api-keys-security")).toHaveTextContent("yalnızca son 4");
  });

  it("checks the key format while typing, without claiming it is valid", async () => {
    renderPage();
    await screen.findByTestId("provider-key-shodan");
    await userEvent.click(navButton("CrowdSec"));
    const gn = screen.getByTestId("provider-key-crowdsec");
    const input = within(gn).getByLabelText("API key");
    await userEvent.type(input, "short");
    expect(within(gn).getByTestId("key-format")).toHaveTextContent("en az 8 karakter");
    await userEvent.type(input, "-key-0123456789");
    expect(within(gn).getByTestId("key-format")).toHaveTextContent("Biçim uygun");
    expect(within(gn).getByTestId("key-format")).toHaveTextContent("CrowdSec söyleyecek");
  });

  it("explains a problem key with what happened and what to do", async () => {
    renderPage();
    const shodan = await screen.findByTestId("provider-key-shodan");
    expect(within(shodan).getByTestId("key-issue")).toHaveTextContent("HTTP 429");
    expect(within(shodan).getByRole("button", { name: "Doğrula" })).toBeEnabled();
  });

  it("selects and focuses the provider from a #provider-<id> link", async () => {
    renderPage(KEYS, "/settings/api-keys#provider-zerobounce");
    const zb = await screen.findByTestId("provider-key-zerobounce");
    await waitFor(() => expect(zb).toHaveFocus());
    expect(navButton("ZeroBounce")).toHaveAttribute("aria-pressed", "true");
  });
});
