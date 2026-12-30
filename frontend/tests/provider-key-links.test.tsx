/**
 * "Hesap aç" / "Key sayfasını aç": the two direct links per provider, on the
 * API key page and in the guide.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import type { ProviderKey } from "@/auth/providerKeysApi";
import { AuthContext } from "@/auth/useAuth";
import { CROWDSEC_FREE_MONTHLY_QUERIES } from "@/lib/crowdsec";
import type { ProviderId } from "@/lib/providerCatalog";
import { ApiKeysPage } from "@/pages/ApiKeysPage";
import { ProviderGuidePage } from "@/pages/ProviderGuidePage";

interface Expected {
  name: string;
  signup: string;
  key: string;
  tip?: string;
  quota?: string;
}

const EXPECTED: Record<ProviderId, Expected> = {
  virustotal: {
    name: "VirusTotal",
    signup: "https://www.virustotal.com/gui/join-us",
    key: "https://www.virustotal.com/gui/my-apikey",
    quota: "Ücretsiz, günde 500 sorgu",
  },
  abuseipdb: {
    name: "AbuseIPDB",
    signup: "https://www.abuseipdb.com/register",
    key: "https://www.abuseipdb.com/account/api/keys",
    tip: "“Create API Key” düğmesine basın",
    quota: "Ücretsiz, günde 1.000 sorgu",
  },
  shodan: { name: "Shodan", signup: "https://account.shodan.io/register", key: "https://account.shodan.io" },
  otx: {
    name: "AlienVault OTX",
    signup: "https://otx.alienvault.com/#signup",
    key: "https://otx.alienvault.com/settings",
    tip: "“OTX Key” alanını kopyalayın",
  },
  crowdsec: {
    name: "CrowdSec",
    signup: "https://app.crowdsec.net/sign-up",
    key: "https://app.crowdsec.net/settings/cti-api-keys",
    tip: "“+ New Key” düğmesine basın, ücretsiz seçeneği seçin",
    quota: `Ücretsiz, ayda ${CROWDSEC_FREE_MONTHLY_QUERIES} sorgu`,
  },
  zerobounce: {
    name: "ZeroBounce",
    signup: "https://www.zerobounce.net/members/signin/register",
    key: "https://www.zerobounce.net/members/API",
    tip: "Kayıt için iş veya kendi alan adınıza ait e-posta gerekir; Gmail gibi ücretsiz adresler kabul edilmez",
    quota: "Ücretsiz, ayda 100 doğrulama",
  },
};
const IDS = Object.keys(EXPECTED) as ProviderId[];
const NOTE = "Giriş sayfası açılırsa giriş yapın, sonra 2. düğmeye yeniden basın.";

function keysWith(status: Partial<Record<ProviderId, ProviderKey["status"]>> = {}): ProviderKey[] {
  return IDS.map((id) => {
    const own = status[id] ?? "not_configured";
    return {
      provider: id, name: EXPECTED[id].name, status: own, last4: own === "not_configured" ? null : "a1b2",
      updated_at: null, checked_at: null, server_key_configured: false,
    };
  });
}

async function openCard(id: ProviderId, status: Partial<Record<ProviderId, ProviderKey["status"]>> = {}) {
  vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
    const keys = keysWith(status);
    const body = init?.method === "PUT" || init?.method === "POST"
      ? { ...keys.find((k) => k.provider === id)!, status: "verified", last4: "a1b2" }
      : { encryption_configured: true, keys };
    return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  }));
  const auth: AuthContextValue = {
    status: "authenticated", user: { username: "ayse", role: "user", email: "a@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
  };
  render(
    <MemoryRouter initialEntries={[`/settings/api-keys#provider-${id}`]}>
      <AuthContext.Provider value={auth}><ApiKeysPage /></AuthContext.Provider>
    </MemoryRouter>,
  );
  return screen.findByTestId(`provider-key-${id}`);
}

function openGuide(id: ProviderId): HTMLElement {
  render(
    <MemoryRouter initialEntries={[`/settings/api-keys/guides/${id}`]}>
      <Routes><Route path="/settings/api-keys/guides/:providerId" element={<ProviderGuidePage />} /></Routes>
    </MemoryRouter>,
  );
  return screen.getByTestId("provider-guide");
}

function expectLinks(root: HTMLElement, { signup, key, tip, quota }: Expected) {
  const area = within(root).getByTestId("key-access");
  const links = within(area).getAllByRole("link");
  expect(links.map((a) => a.getAttribute("href"))).toEqual([signup, key]);
  expect(links.map((a) => a.textContent)).toEqual([
    "1 · Hesap aç (yeni sekmede açılır)", "2 · Key sayfasını aç (yeni sekmede açılır)",
  ]);
  for (const link of links) {
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  }
  expect(area).toHaveTextContent(NOTE);
  if (tip) expect(within(area).getByTestId("key-tip")).toHaveTextContent(tip);
  else expect(within(area).queryByTestId("key-tip")).not.toBeInTheDocument();
  if (quota) expect(within(area).getByTestId("key-quota")).toHaveTextContent(quota);
  else expect(within(area).queryByTestId("key-quota")).not.toBeInTheDocument();
}

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
});
afterEach(() => vi.unstubAllGlobals());

describe("provider key links", () => {
  it.each(IDS)("%s: card without a key shows both links, the tip and the quota", async (id) => {
    expectLinks(await openCard(id), EXPECTED[id]);
  });

  it.each(IDS)("%s: the guide shows the same links, tip and quota", (id) => {
    expectLinks(openGuide(id), EXPECTED[id]);
  });

  it.each(IDS)("%s: with a saved key only the small key page link stays", async (id) => {
    const card = await openCard(id, { [id]: "verified" });
    expect(within(card).queryByTestId("key-access")).not.toBeInTheDocument();
    expect(within(card).queryByTestId("key-tip")).not.toBeInTheDocument();
    expect(card).not.toHaveTextContent("Hesap aç");
    const link = within(card).getByRole("link", { name: /^Key sayfasını aç\s?\(yeni sekmede açılır\)$/ });
    expect(link).toHaveAttribute("href", EXPECTED[id].key);
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    if (id !== "crowdsec") expect(within(card).queryByTestId("key-quota")).not.toBeInTheDocument();
  });

  it("CrowdSec with a key keeps a small quota note that describes Doğrula", async () => {
    const card = await openCard("crowdsec", { crowdsec: "verified" });
    const note = within(card).getByTestId("key-quota");
    expect(note).toHaveTextContent(`ayda ${CROWDSEC_FREE_MONTHLY_QUERIES} sorgu`);
    expect(note).toHaveTextContent("Her doğrulama ve her IP analizi bu kotadan bir sorgu harcar.");
    expect(within(card).getByRole("button", { name: "Doğrula" })).toHaveAccessibleDescription(note.textContent!);
  });

  it("says CrowdSec's quota once", async () => {
    const card = await openCard("crowdsec");
    expect(card.textContent!.split(String(CROWDSEC_FREE_MONTHLY_QUERIES))).toHaveLength(2);
    expect(within(card).queryByTestId("key-quick-steps")).not.toBeInTheDocument();
  });
});

describe("start here", () => {
  const button = (name: string) => screen.getByRole("button", { name: new RegExp(`^${name} —`) });

  it("marks only VirusTotal and AbuseIPDB, also for screen readers", async () => {
    await openCard("shodan");
    expect(screen.getAllByText("Buradan başla")).toHaveLength(2);
    for (const name of ["VirusTotal", "AbuseIPDB"]) {
      expect(within(button(name)).getByText("Buradan başla")).toBeInTheDocument();
      expect(button(name)).toHaveAccessibleName(`${name} — Key eklenmemiş — Buradan başla`);
    }
  });

  it("goes away once a key is saved", async () => {
    const card = await openCard("virustotal");
    await userEvent.type(within(card).getByLabelText("API key"), "ornek-key-0123456789-abcdef");
    await userEvent.click(within(card).getByRole("button", { name: "Kaydet ve doğrula" }));
    await waitFor(() => expect(within(button("VirusTotal")).queryByText("Buradan başla")).not.toBeInTheDocument());
    expect(within(button("AbuseIPDB")).getByText("Buradan başla")).toBeInTheDocument();
  });
});

describe("steps and tab switch", () => {
  const states = (card: HTMLElement) =>
    within(within(card).getByRole("list", { name: "Key ekleme adımları" }))
      .getAllByRole("listitem").map((li) => li.dataset.state);

  it("'Key'i al' is done only once a key is in the field", async () => {
    const card = await openCard("virustotal");
    expect(states(card)).toEqual(["now", "todo", "todo"]);
    const input = within(card).getByLabelText("API key");
    await userEvent.type(input, "ornek-key-0123456789-abcdef");
    expect(states(card)).toEqual(["done", "done", "now"]);
    await userEvent.clear(input);
    expect(states(card)).toEqual(["now", "todo", "todo"]);
  });

  it("keeps the provider and the typed key after leaving the tab and coming back", async () => {
    const card = await openCard("otx");
    await userEvent.type(within(card).getByLabelText("API key"), "ornek-key-0123456789-abcdef");
    const hidden = vi.spyOn(document, "hidden", "get");
    for (const away of [true, false]) {
      hidden.mockReturnValue(away);
      act(() => {
        document.dispatchEvent(new Event("visibilitychange"));
        window.dispatchEvent(new Event(away ? "blur" : "focus"));
      });
    }
    hidden.mockRestore();
    expect(within(screen.getByTestId("provider-key-otx")).getByLabelText("API key")).toHaveValue("ornek-key-0123456789-abcdef");
  });
});
