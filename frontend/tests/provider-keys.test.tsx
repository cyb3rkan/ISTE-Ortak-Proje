/**
 * "API Key'lerim" (`/settings/api-keys`) — sözleşme:
 * docs/tr/security/accounts-api-contract.md.
 *
 *  - Kaydetme key'i provider'da dener; reddedilen key kaydedilmez, eskisi kalır.
 *  - Ham key yalnızca kaydetme isteğinin gövdesinde, bir kez gönderilir;
 *    kayıttan sonra input temizlenir ve key ekranda hiç görünmez.
 *  - Durum ("Doğrulandı" dahil) yalnızca backend yanıtından gelir.
 *  - Başlangıç yöneticisi ve oturumsuz ziyaretçi istek göndermez.
 *  - Şifreleme yapılandırılmamışsa kaydetme kapalıdır.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, within } from "@testing-library/react";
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

const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"] as const;
const NAMES: Record<string, string> = {
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", shodan: "Shodan",
  otx: "AlienVault OTX", crowdsec: "CrowdSec", zerobounce: "ZeroBounce",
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

function problem(code: string, status: number, extra: object = {}): Response {
  return new Response(
    JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail: "ham sunucu metni", ...extra }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}

const VERIFIED = key("virustotal", { status: "verified", last4: "cdef", checked_at: "2026-10-31T10:00:01Z" });
const saveButton = (card: HTMLElement) => within(card).getByRole("button", { name: "Kaydet ve doğrula" });

/** Leaves the next request unanswered until the returned function is called. */
function hold(): (response: Response) => void {
  let release: (response: Response) => void = () => undefined;
  fetchMock.mockImplementationOnce(() => new Promise<Response>((resolve) => { release = resolve; }));
  return (response) => release(response);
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

/**
 * The page shows one provider at a time (status-grouped list on the left,
 * detail on the right): pick it in the list, then work inside its panel.
 */
async function openKey(provider: (typeof IDS)[number]): Promise<HTMLElement> {
  const nav = await screen.findByRole("navigation", { name: "Provider key'leri" });
  await userEvent.click(within(nav).getByRole("button", { name: new RegExp(`^${NAMES[provider]} — `) }));
  return screen.getByTestId(`provider-key-${provider}`);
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
  // The usage reads beside the list have their own tests (provider-usage.test.tsx);
  // `fetchMock` keeps counting the key requests alone.
  vi.stubGlobal("fetch", (url: string, init?: RequestInit) =>
    String(url).includes("/me/provider-usage") ? Promise.resolve(json({ providers: [] })) : fetchMock(url, init));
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
    expect(screen.getByText(/Sistem Yöneticisi provider key saklayamaz/)).toBeInTheDocument();
    expect(screen.getByText(/kayıtlı bir hesapla giriş yapıp API key ekleyin/)).toBeInTheDocument();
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
  it("her provider için durumu ve analizde kullanılıp kullanılmayacağını gösterir", async () => {
    responses.push(json(list(true, { otx: { status: "verified" }, shodan: { status: "saved_unverified" } })));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    expect(within(vt).getByTestId("provider-key-status")).toHaveTextContent("Key eklenmemiş");
    // Strict own-key mode: a server key is never a fallback for a user.
    expect(within(vt).getByTestId("server-key-note")).toHaveTextContent(/Key eklemezseniz bu provider analizlerinizde kullanılmaz/);
    expect(within(vt).getByTestId("server-key-note")).not.toHaveTextContent(/sunucu/);
    const shodan = await openKey("shodan");
    expect(within(shodan).getByTestId("server-key-note")).toHaveTextContent(/doğrulanana kadar analizde kullanılmaz/);
    const otx = await openKey("otx");
    expect(within(otx).getByTestId("server-key-note")).toHaveTextContent(/kendi key'iniz kullanılır/);
    expect(screen.getByText(/yalnızca doğrulanmış key'lerinizle yapılır/)).toBeInTheDocument();
    expect(new Headers(call(0)[1].headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("geçersiz biçimdeki key'i göndermez", async () => {
    responses.push(json(list()));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText("API key"), "has space 123");
    await userEvent.click(within(vt).getByRole("button", { name: "Kaydet ve doğrula" }));
    expect(within(vt).getByRole("alert")).toHaveTextContent(/boşluk/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("key'i tek istekle denetip kaydeder: /check çağrılmaz, alan temizlenir, kullanıldığı yazar", async () => {
    responses.push(json(list()));
    const { container } = renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText("API key"), RAW_KEY);
    responses.push(json(VERIFIED));
    await userEvent.click(saveButton(vt));

    expect(await within(vt).findByText("••••cdef")).toBeInTheDocument();
    const [url, init] = call(1);
    expect(url).toMatch(/\/api\/v1\/me\/provider-keys\/virustotal$/);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ api_key: RAW_KEY });
    expect(fetchMock).toHaveBeenCalledTimes(2); // list + save: saving already tried the key
    expect(within(vt).getByTestId("provider-key-status")).toHaveTextContent("Doğrulandı");
    expect(within(vt).getByRole("status")).toHaveTextContent(
      "VirusTotal key'i doğrulandı ve kaydedildi. Artık analizlerinizde bu key kullanılıyor.",
    );
    const input = within(vt).getByLabelText(/Yeni API key/);
    expect(input).toHaveValue("");
    expect(input).toHaveAttribute("type", "password");
    expect(container.innerHTML).not.toContain(RAW_KEY);
  });

  it("denerken bekleme metnini gösterir ve bildirir; ikinci tıklama ve Enter istek göndermez", async () => {
    responses.push(json(list(true, { virustotal: { status: "verified", last4: "0001" } })));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    const input = within(vt).getByLabelText(/Yeni API key/);
    await userEvent.type(input, RAW_KEY);
    const answer = hold();
    await userEvent.dblClick(saveButton(vt));

    const busy = within(vt).getByRole("button", { name: "Doğrulanıyor…" });
    expect(within(vt).getByRole("status")).toHaveTextContent("VirusTotal key'i doğrulanıyor. En fazla 15 saniye sürer");
    expect(busy).toHaveAttribute("aria-disabled", "true");
    expect(busy).toHaveFocus(); // not `disabled`: keyboard users keep their place
    await userEvent.click(busy);
    await userEvent.type(input, "x{Enter}");
    expect(input).toHaveValue(RAW_KEY);
    expect(within(vt).getByRole("button", { name: "Doğrula" })).toBeDisabled();
    expect(within(vt).getByRole("button", { name: "Sil" })).toBeDisabled();
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await act(async () => answer(json(VERIFIED)));
    expect(saveButton(vt)).toBeInTheDocument();
    expect(within(vt).getByRole("status")).not.toHaveTextContent("15 saniye");
  });

  it("deneme sürerken başka provider'a geçilirse ikinci istek engellenir ve sonuç kaybolmaz", async () => {
    responses.push(json(list()));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText("API key"), RAW_KEY);
    const answer = hold();
    await userEvent.click(saveButton(vt));
    await openKey("otx");
    const again = await openKey("virustotal");
    expect(within(again).getByRole("button", { name: "Doğrulanıyor…" })).toHaveAttribute("aria-disabled", "true");
    await openKey("otx");
    await act(async () => answer(problem("provider-key-invalid", 422)));
    expect(screen.getByTestId("api-keys-notice")).toHaveTextContent(/VirusTotal: Key kaydedilmedi\./);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  // code, HTTP status, own text, is the typed key kept for another try?
  const REFUSALS = [
    ["provider-key-invalid", 422, /VirusTotal bu key'i kabul etmedi/, false],
    ["provider-key-permission-denied", 422, /yetkisi bu sorgu için yetmiyor/, false],
    ["provider-key-in-use", 409, /başka bir hesapta kayıtlı/, false],
    ["provider-key-rate-limited", 503, /VirusTotal, bu key'in sorgu limitinin dolduğunu bildirdi/, true],
    ["provider-unreachable", 503, /VirusTotal yanıt vermedi veya bağlantı kurulamadı/, true],
    ["provider-error", 502, /VirusTotal beklenmeyen bir yanıt verdi/, true],
    ["provider-key-check-busy", 503, /key denenmek üzere gönderilmedi/, true],
    ["rate-limit", 429, /Çok sık deneme yaptınız\. 40 saniye sonra/, true],
  ] as const;

  it.each(REFUSALS)("%s: kaydedilmediğini ve nedenini yazar", async (code, status, text, keepsInput) => {
    responses.push(json(list()));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    const input = within(vt).getByLabelText("API key");
    await userEvent.type(input, RAW_KEY);
    responses.push(problem(code, status, code === "rate-limit" ? { retry_after_seconds: 40 } : {}));
    await userEvent.click(saveButton(vt));

    const alert = await within(vt).findByRole("alert");
    expect(alert).toHaveTextContent("Key kaydedilmedi.");
    expect(alert).toHaveTextContent(text);
    expect(alert).not.toHaveTextContent("ham sunucu metni");
    expect(alert).not.toHaveTextContent("Eski key'iniz");
    expect(input).toHaveValue(keepsInput ? RAW_KEY : "");
    if (!keepsInput) expect(input).toHaveFocus();
    expect(within(vt).getByTestId("provider-key-status")).toHaveTextContent("Key eklenmemiş");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it.each(REFUSALS)("%s: doğrulanmış eski key kullanılmaya devam eder", async (code, status) => {
    responses.push(json(list(true, { virustotal: { status: "verified", last4: "0001" } })));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText(/Yeni API key/), RAW_KEY);
    responses.push(problem(code, status));
    await userEvent.click(saveButton(vt));
    expect(await within(vt).findByRole("alert")).toHaveTextContent("Eski key'iniz kullanılmaya devam ediyor.");
    expect(within(vt).getByTestId("provider-key-status")).toHaveTextContent("Doğrulandı");
    expect(within(vt).getByText("••••0001")).toBeInTheDocument();
  });

  it("doğrulanmamış eski key için kullanıldığını söylemez", async () => {
    responses.push(json(list(true, { virustotal: { status: "invalid", last4: "0001" } })));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText(/Yeni API key/), RAW_KEY);
    responses.push(problem("provider-key-invalid", 422));
    await userEvent.click(saveButton(vt));
    expect(await within(vt).findByRole("alert")).not.toHaveTextContent("Eski key'iniz");
  });

  it("provider-key-changed: listeyi yeniler, yazılan key'i korur", async () => {
    responses.push(json(list(true, { virustotal: { status: "verified", last4: "0001" } })));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText(/Yeni API key/), RAW_KEY);
    responses.push(problem("provider-key-changed", 409));
    responses.push(json(list())); // deleted meanwhile
    await userEvent.click(saveButton(vt));
    const alert = await within(vt).findByRole("alert");
    expect(alert).toHaveTextContent(/Key kaydedilmedi\..*kayıtlı key bu sırada değişti veya silindi.*Liste yenilendi/);
    expect(alert).not.toHaveTextContent("Eski key'iniz");
    expect(within(vt).getByTestId("provider-key-status")).toHaveTextContent("Key eklenmemiş");
    expect(within(vt).getByLabelText("API key")).toHaveValue(RAW_KEY);
    expect(call(2)[1].method ?? "GET").toBe("GET");
  });

  it("yanıt hiç gelmezse kaydedilmedi demez, listeyi yeniler", async () => {
    responses.push(json(list()));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText("API key"), RAW_KEY);
    fetchMock.mockImplementationOnce(async () => { throw new TypeError("Failed to fetch"); });
    responses.push(json(list(true, { virustotal: { status: "verified", last4: "cdef" } })));
    await userEvent.click(saveButton(vt));
    const alert = await within(vt).findByRole("alert");
    expect(alert).toHaveTextContent(/kaydedilip kaydedilmediği bilinmiyor/);
    expect(alert).not.toHaveTextContent("Key kaydedilmedi");
    expect(within(vt).getByTestId("provider-key-status")).toHaveTextContent("Doğrulandı");
  });

  it("sunucuda saklama kapalıysa sunucunun açıklamasını gösterir", async () => {
    responses.push(json(list()));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText("API key"), RAW_KEY);
    responses.push(problem("authentication-unavailable", 503, { detail: "Hesap işlemleri geçici olarak kullanılamıyor." }));
    await userEvent.click(saveButton(vt));
    expect(await within(vt).findByRole("alert")).toHaveTextContent(/Key kaydedilmedi\..*geçici olarak kullanılamıyor/);
  });

  it("key'i tarayıcı depolamasına yazmaz", async () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    responses.push(json(list()));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    await userEvent.type(within(vt).getByLabelText("API key"), RAW_KEY);
    responses.push(problem("provider-unreachable", 503));
    await userEvent.click(saveButton(vt));
    await within(vt).findByRole("alert");
    expect(JSON.stringify(setItem.mock.calls)).not.toContain(RAW_KEY);
    expect(document.cookie).not.toContain(RAW_KEY);
    setItem.mockRestore();
  });

  it("Doğrula yalnızca kayıtlı key'de görünür; sunucu meşgulse key durumunun değişmediğini yazar", async () => {
    responses.push(json(list(true, { otx: { status: "saved_unverified", last4: "cdef" } })));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    expect(within(vt).queryByRole("button", { name: "Doğrula" })).not.toBeInTheDocument();
    const otx = await openKey("otx");
    responses.push(problem("provider-key-check-busy", 503));
    await userEvent.click(within(otx).getByRole("button", { name: "Doğrula" }));
    const alert = await within(otx).findByRole("alert");
    expect(alert).toHaveTextContent(/Key doğrulanamadı\..*Kayıtlı key'in durumu değişmedi/);
    expect(alert).not.toHaveTextContent("kaydedilmedi");
  });

  it("OTX'in geçersiz key'i 403 ile bildirdiğini yazar", async () => {
    responses.push(json(list(true, { otx: { status: "invalid" }, shodan: { status: "invalid" } })));
    renderWith(STORED);
    expect(within(await openKey("otx")).getByTestId("key-issue")).toHaveTextContent("HTTP 403");
    expect(within(await openKey("shodan")).getByTestId("key-issue")).toHaveTextContent("HTTP 401");
  });

  it.each([
    ["verified", "Doğrulandı"],
    ["invalid", "Geçersiz key"],
    ["permission_denied", "Yetki yetersiz"],
    ["rate_limited", "Limit dolu"],
  ] as const)("doğrulama sonucunu backend'den alır: %s", async (status, label) => {
    responses.push(json(list(true, { virustotal: { status: "saved_unverified", last4: "cdef" } })));
    renderWith(STORED);
    const vt = await openKey("virustotal");
    responses.push(json(key("virustotal", { status, last4: "cdef", checked_at: "2026-10-31T10:05:00Z" })));
    await userEvent.click(within(vt).getByRole("button", { name: "Doğrula" }));
    expect(call(1)[0]).toMatch(/\/me\/provider-keys\/virustotal\/check$/);
    expect(await within(vt).findByTestId("provider-key-status")).toHaveTextContent(label);
    expect(screen.getByTestId("api-keys-notice")).toHaveTextContent(label);
  });

  it("key'i onaydan sonra siler", async () => {
    responses.push(json(list(true, { otx: { status: "verified" } })));
    renderWith(STORED);
    const otx = await openKey("otx");
    await userEvent.click(within(otx).getByRole("button", { name: "Sil" }));
    const confirm = within(otx).getByTestId("provider-key-delete-confirm");
    expect(confirm).toHaveTextContent(/key'i silinsin mi\? Bu provider artık analizlerinizde kullanılmaz\./);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    responses.push(json(key("otx")));
    await userEvent.click(within(confirm).getByRole("button", { name: "Evet, key'i sil" }));
    expect(call(1)[1].method).toBe("DELETE");
    expect(await within(otx).findByText("Key eklenmemiş")).toBeInTheDocument();
  });

  it("silme onayında Vazgeç istek göndermez", async () => {
    responses.push(json(list(true, { virustotal: { status: "verified", last4: "cdef" } })));
    renderWith(STORED);
    const vt = await openKey("virustotal");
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
    const otx = await openKey("otx");
    await userEvent.click(within(otx).getByRole("button", { name: "Sil" }));
    await userEvent.keyboard("{Escape}");
    expect(within(otx).queryByTestId("provider-key-delete-confirm")).not.toBeInTheDocument();
    expect(within(otx).getByRole("button", { name: "Sil" })).toHaveFocus();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("şifreleme yapılandırılmamışsa kaydetmeyi kapatır", async () => {
    responses.push(json(list(false)));
    renderWith(STORED);
    const notice = await screen.findByTestId("encryption-not-configured");
    // No server-key fallback any more: without stored keys nothing can be analysed.
    expect(notice).toHaveTextContent(/analiz yapılamaz/);
    expect(notice).not.toHaveTextContent(/sunucu key'leriyle çalışmaya devam/);
    const vt = await openKey("virustotal");
    expect(within(vt).getByLabelText("API key")).toBeDisabled();
  });

  it("beklenmeyen yanıt şeklini reddeder", async () => {
    responses.push(json({ encryption_configured: true, keys: [{ provider: "evilcorp" }] }));
    renderWith(STORED);
    expect(await screen.findByText(/beklenmeyen bir provider key yanıtı/)).toBeInTheDocument();
  });
});
