/**
 * "API Key'lerim" (`/settings/api-keys`) — sözleşme:
 * docs/tr/security/accounts-api-contract.md.
 *
 *  - Ham key yalnızca kaydetme isteğinin gövdesinde, bir kez gönderilir;
 *    kayıttan sonra input temizlenir ve key ekranda hiç görünmez.
 *  - Durum ("Doğrulandı" dahil) yalnızca backend yanıtından gelir.
 *  - Başlangıç yöneticisi ve oturumsuz ziyaretçi istek göndermez.
 *  - Şifreleme yapılandırılmamışsa kaydetme kapalıdır.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue, AuthUser } from "@/auth/authTypes";
import type { ProviderKey } from "@/auth/providerKeysApi";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { Sidebar } from "@/components/layout/Sidebar";
import { ApiKeysPage } from "@/pages/ApiKeysPage";

const STORED: AuthUser = { username: "ayse", role: "user", email: "ayse@example.com", email_verified: true };
const BOOTSTRAP: AuthUser = { username: "admin", role: "admin" };
const RAW_KEY = "vt-0123456789abcdef0123456789abcdef";

const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "greynoise", "zerobounce"] as const;
const NAMES: Record<string, string> = {
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", shodan: "Shodan",
  otx: "AlienVault OTX", greynoise: "GreyNoise", zerobounce: "ZeroBounce",
};

function key(provider: (typeof IDS)[number], over: Partial<ProviderKey> = {}): ProviderKey {
  return {
    provider, name: NAMES[provider], status: "not_configured", last4: null,
    updated_at: null, checked_at: null, server_key_configured: provider === "virustotal", ...over,
  };
}

function list(encryption = true, overrides: Partial<Record<string, Partial<ProviderKey>>> = {}) {
  return { encryption_configured: encryption, keys: IDS.map((id) => key(id, overrides[id])) };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function authAs(account: AuthUser | null): AuthContextValue {
  return {
    status: account ? "authenticated" : "anonymous",
    user: account,
    login: async () => undefined,
    logout: async () => undefined,
    getAccessToken: () => "test-token",
  };
}

function renderWith(account: AuthUser | null, ui = <ApiKeysPage />) {
  return render(
    <MemoryRouter>
      <AuthContext.Provider value={authAs(account)}>{ui}</AuthContext.Provider>
    </MemoryRouter>,
  );
}

const fetchMock = vi.fn();
let responses: Response[] = [];

beforeEach(() => {
  responses = [];
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (url: string) => {
    const next = responses.shift();
    if (!next) throw new Error(`unexpected request: ${String(url)}`);
    return next;
  });
  vi.stubGlobal("fetch", fetchMock);
  setAccessToken("test-token");
});

afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
});

function call(i: number): [string, RequestInit] {
  return fetchMock.mock.calls[i] as [string, RequestInit];
}

describe("ApiKeysPage — erişim", () => {
  it("oturumsuz ziyaretçi ve başlangıç yöneticisi için istek göndermez", () => {
    const { unmount } = renderWith(null);
    expect(screen.getByText("Bu sayfa için oturum açmanız gerekir.")).toBeInTheDocument();
    unmount();
    renderWith(BOOTSTRAP);
    expect(screen.getByText(/Başlangıç yöneticisi sunucu key'lerini kullanır/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("menüde API Key'lerim bağlantısı oturum açan her role görünür", () => {
    const { unmount } = renderWith(null, <Sidebar />);
    expect(screen.queryByRole("link", { name: "API Key'lerim" })).not.toBeInTheDocument();
    unmount();
    renderWith(STORED, <Sidebar />);
    expect(screen.getByRole("link", { name: "API Key'lerim" })).toHaveAttribute("href", "/settings/api-keys");
  });
});

describe("ApiKeysPage — key yönetimi", () => {
  it("her provider için durumu ve sunucu key yedeğini gösterir", async () => {
    responses.push(json(list()));
    renderWith(STORED);
    const vt = await screen.findByTestId("provider-key-virustotal");
    expect(within(vt).getByTestId("provider-key-status")).toHaveTextContent("Key eklenmemiş");
    expect(within(vt).getByTestId("server-key-note")).toHaveTextContent(/sunucunun key'i kullanılır/);
    const shodan = screen.getByTestId("provider-key-shodan");
    expect(within(shodan).getByTestId("server-key-note")).toHaveTextContent(/analizde kullanılmaz/);
    expect(new Headers(call(0)[1].headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("key'i bir kez gönderir, input'u temizler ve key'i ekranda göstermez", async () => {
    responses.push(json(list()));
    const { container } = renderWith(STORED);
    const vt = await screen.findByTestId("provider-key-virustotal");
    await userEvent.type(within(vt).getByLabelText("API key"), RAW_KEY);
    responses.push(json(key("virustotal", { status: "saved_unverified", last4: "cdef", updated_at: "2026-10-31T10:00:00Z" })));
    await userEvent.click(within(vt).getByRole("button", { name: "Kaydet" }));

    const [url, init] = call(1);
    expect(url).toMatch(/\/api\/v1\/me\/provider-keys\/virustotal$/);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ api_key: RAW_KEY });
    expect(await within(vt).findByText("••••cdef")).toBeInTheDocument();
    expect(within(vt).getByTestId("provider-key-status")).toHaveTextContent("Kayıtlı · doğrulanmadı");
    expect((within(vt).getByLabelText(/Yeni API key/) as HTMLInputElement).value).toBe("");
    expect(container.textContent).not.toContain(RAW_KEY);
    expect(within(vt).getByLabelText(/Yeni API key/)).toHaveAttribute("type", "password");
  });

  it("geçersiz biçimdeki key'i göndermez", async () => {
    responses.push(json(list()));
    renderWith(STORED);
    const vt = await screen.findByTestId("provider-key-virustotal");
    await userEvent.type(within(vt).getByLabelText("API key"), "has space 123");
    await userEvent.click(within(vt).getByRole("button", { name: "Kaydet" }));
    expect(within(vt).getByRole("alert")).toHaveTextContent(/boşluk/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["verified", "Doğrulandı"],
    ["invalid", "Invalid key"],
    ["rate_limited", "Rate limit"],
  ] as const)("doğrulama sonucunu backend'den alır: %s", async (status, label) => {
    responses.push(json(list(true, { virustotal: { status: "saved_unverified", last4: "cdef" } })));
    renderWith(STORED);
    const vt = await screen.findByTestId("provider-key-virustotal");
    responses.push(json(key("virustotal", { status, last4: "cdef", checked_at: "2026-10-31T10:05:00Z" })));
    await userEvent.click(within(vt).getByRole("button", { name: "Doğrula" }));
    expect(call(1)[0]).toMatch(/\/me\/provider-keys\/virustotal\/check$/);
    expect(await within(vt).findByTestId("provider-key-status")).toHaveTextContent(label);
    expect(screen.getByTestId("api-keys-notice")).toHaveTextContent(label);
  });

  it("key'i onaydan sonra siler", async () => {
    responses.push(json(list(true, { otx: { status: "verified" } })));
    renderWith(STORED);
    const otx = await screen.findByTestId("provider-key-otx");
    await userEvent.click(within(otx).getByRole("button", { name: "Sil" }));
    const confirm = within(otx).getByTestId("provider-key-delete-confirm");
    expect(confirm).toHaveTextContent(/key'i silinsin mi\? Analizlerde sunucunun key'i kullanılır \(varsa\)\./);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    responses.push(json(key("otx")));
    await userEvent.click(within(confirm).getByRole("button", { name: "Evet, key'i sil" }));
    expect(call(1)[1].method).toBe("DELETE");
    expect(await within(otx).findByText("Key eklenmemiş")).toBeInTheDocument();
  });

  it("silme onayında Vazgeç istek göndermez", async () => {
    responses.push(json(list(true, { virustotal: { status: "verified", last4: "cdef" } })));
    renderWith(STORED);
    const vt = await screen.findByTestId("provider-key-virustotal");
    await userEvent.click(within(vt).getByRole("button", { name: "Sil" }));
    const confirm = within(vt).getByTestId("provider-key-delete-confirm");
    expect(confirm).toHaveTextContent("VirusTotal key'i silinsin mi?");
    const cancel = within(confirm).getByRole("button", { name: "Vazgeç" });
    expect(cancel).toHaveFocus();
    await userEvent.click(cancel);
    expect(within(vt).queryByTestId("provider-key-delete-confirm")).not.toBeInTheDocument();
    expect(within(vt).getByRole("button", { name: "Sil" })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("silme onayı Esc ile kapanır", async () => {
    responses.push(json(list(true, { otx: { status: "verified" } })));
    renderWith(STORED);
    const otx = await screen.findByTestId("provider-key-otx");
    await userEvent.click(within(otx).getByRole("button", { name: "Sil" }));
    await userEvent.keyboard("{Escape}");
    expect(within(otx).queryByTestId("provider-key-delete-confirm")).not.toBeInTheDocument();
    expect(within(otx).getByRole("button", { name: "Sil" })).toHaveFocus();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("şifreleme yapılandırılmamışsa kaydetmeyi kapatır", async () => {
    responses.push(json(list(false)));
    renderWith(STORED);
    expect(await screen.findByTestId("encryption-not-configured")).toBeInTheDocument();
    const vt = screen.getByTestId("provider-key-virustotal");
    expect(within(vt).getByLabelText("API key")).toBeDisabled();
  });

  it("beklenmeyen yanıt şeklini reddeder", async () => {
    responses.push(json({ encryption_configured: true, keys: [{ provider: "evilcorp" }] }));
    renderWith(STORED);
    expect(await screen.findByText(/beklenmeyen bir provider key yanıtı/)).toBeInTheDocument();
  });
});
