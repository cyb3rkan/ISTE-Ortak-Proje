/**
 * Provider kullanımı: "API Key'lerim", analiz sayfaları ve Yönetici'nin kullanıcı
 * detayı (sahte fetch). Bilinmeyen değer 0 olmaz; sürekli sorgulama yoktur.
 */
import { StrictMode } from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthUser } from "@/auth/authTypes";
import type { ProviderUsage } from "@/auth/usageApi";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { queriesPerProvider, shortfalls, usageLevel, usageNumbers, usageShort } from "@/lib/usage";
import { AnalyzePage } from "@/pages/AnalyzePage";
import { ApiKeysPage } from "@/pages/ApiKeysPage";
import { BatchAnalyzePage } from "@/pages/BatchAnalyzePage";

import {
  EMPTY_AUDIT, MANAGER, SHELL_ROUTES, SYSTEM, SYSTEM_STATUS, account, json, problem, renderPages, session, stubApi, type Reply,
} from "./support/adminHarness";

const USER: AuthUser = { username: "ayse", role: "user", email: "a@example.com", email_verified: true };
const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"] as const;
const LIST = "GET /me/provider-usage";
const VT = "POST /me/provider-usage/virustotal/refresh";
const ZB = "POST /me/provider-usage/zerobounce/refresh";

function usage(provider: (typeof IDS)[number], over: Partial<ProviderUsage> = {}): ProviderUsage {
  return {
    provider, name: provider === "virustotal" ? "VirusTotal" : provider === "zerobounce" ? "ZeroBounce" : provider,
    key_configured: true, used: null, limit: null, remaining: null, period: "day", resets_at: null, source: "counted",
    measured_at: null, requests_today: 0, ...over,
  };
}
const day = (used: number, over: Partial<ProviderUsage> = {}) =>
  usage("virustotal", { used, limit: 500, remaining: 500 - used, resets_at: "2027-01-01T00:00:00Z", ...over });
const credits = (remaining: number | null) =>
  usage("zerobounce", { remaining, period: "credits", source: remaining === null ? null : "provider", measured_at: remaining === null ? null : "2026-12-30T08:00:00Z" });
const keys = (...own: string[]) => json({
  encryption_configured: true,
  keys: IDS.map((provider) => ({
    provider, name: provider, status: own.includes(provider) ? "verified" : "not_configured",
    last4: own.includes(provider) ? "a1b2" : null, updated_at: null, checked_at: null, server_key_configured: false,
  })),
});
const list = (...providers: ProviderUsage[]) => json({ providers });
const refreshed = (u: ProviderUsage, minutes: number | null = 10) =>
  json({ ...u, refreshed: true, next_refresh_at: minutes === null ? null : new Date(Date.now() + minutes * 60_000).toISOString() });

const wrap = (page: React.ReactNode, user = USER) => (
  <MemoryRouter><AuthContext.Provider value={session(user)}>{page}</AuthContext.Provider></MemoryRouter>
);

beforeEach(() => {
  window.sessionStorage.clear();
  setAccessToken("test-token");
});
afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("sayılar ve seviyeler", () => {
  it.each([
    [day(0), "normal"], [day(399), "normal"], [day(400), "warn"], [day(499), "warn"], [day(500), "full"], [day(600, { remaining: 0 }), "full"],
    [usage("shodan"), "unknown"], [credits(5), "unknown"], [credits(0), "full"], [credits(null), "unknown"],
  ] as const)("%# seviyesi %s", (u, level) => expect(usageLevel(u)).toBe(level));

  it("bilinmeyeni 0 yazmaz, bilinen 0'ı yazar", () => {
    expect(usageNumbers(credits(null))).toBe("Kalan kredi henüz okunmadı");
    expect(usageShort(credits(null))).toBe("okunmadı");
    expect(usageNumbers(credits(0))).toBe("0 kredi kaldı");
    expect(usageNumbers(usage("abuseipdb", { limit: 1000 }))).toBe("Sınır 1.000");
    expect(usageNumbers(usage("shodan", { requests_today: 12 }))).toBe("Bugün 12 sorgu");
    expect(usageNumbers(day(42))).toBe("42 / 500 kullanıldı · 458 kaldı");
  });

  it("IOC başına, destekleyen provider için bir sorgu sayar", () => {
    const iocs = ["8.8.8.8", "example.com", "a@example.com", "çöp"];
    expect(Object.fromEntries(queriesPerProvider(iocs))).toEqual({ virustotal: 2, abuseipdb: 1, shodan: 2, otx: 2, crowdsec: 1, zerobounce: 1 });
    expect(Object.fromEntries(queriesPerProvider(iocs, "email"))).toEqual({ zerobounce: 1 });
    const all = new Set<string>(IDS);
    expect(shortfalls(iocs, "auto", [day(499), credits(null)], all)).toEqual([{ provider: "virustotal", name: "VirusTotal", needed: 2, remaining: 1 }]);
    expect(shortfalls(iocs, "auto", [day(498)], all)).toEqual([]);
    expect(shortfalls(iocs, "auto", [day(500)], new Set(["otx"]))).toEqual([]);
  });
});

describe("API Key'lerim", () => {
  const open = (routes: Record<string, Reply>, own = ["virustotal", "zerobounce", "shodan"]) => {
    const api = stubApi({ "GET /me/provider-keys": keys(...own), ...routes });
    render(<StrictMode>{wrap(<ApiKeysPage />)}</StrictMode>);
    return api;
  };

  it("key'i olanları gösterir; sınırı bilinmeyende çubuk yoktur; notlar bir kez yazar", async () => {
    open({
      [LIST]: list(day(410), usage("shodan", { requests_today: 3 }), usage("otx", { key_configured: false }), credits(null)),
      [VT]: refreshed(day(410, { source: "provider", measured_at: "2026-12-30T08:00:00Z" })), [ZB]: refreshed(credits(87)),
    });
    const vt = await screen.findByTestId("usage-virustotal");
    expect(vt).toHaveTextContent("410 / 500 kullanıldı · 90 kaldı");
    expect(vt).toHaveTextContent("Azalıyor");
    expect(vt).toHaveTextContent(/Dönem: günlük · Yenilenme: /);
    expect(within(vt).getByTestId("usage-bar-virustotal")).toHaveAttribute("data-level", "warn");
    const shodan = screen.getByTestId("usage-shodan");
    expect(shodan).toHaveTextContent("Bugün 3 sorgu");
    expect(shodan).toHaveTextContent("Sınır bilinmiyor");
    expect(shodan).toHaveTextContent("başka yerde yaptığı sorgular görünmez");
    expect(within(shodan).queryByRole("img")).not.toBeInTheDocument();
    expect(screen.queryByTestId("usage-otx")).not.toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("usage-zerobounce")).toHaveTextContent("87 kredi kaldı"));
    expect(screen.getAllByText("Önbellekten gelen sonuç kota harcamaz.")).toHaveLength(1);
    expect(screen.getByTestId("usage-panel")).not.toHaveTextContent(/son kullanma|süresi/i);
  });

  it("VirusTotal ve ZeroBounce'u açılışta bir kez yeniler (StrictMode'da da); süre dolana kadar düğme pasiftir", async () => {
    const { calls } = open({ [LIST]: list(day(1), credits(null)), [VT]: refreshed(day(2)), [ZB]: refreshed(credits(87), null) });
    const button = await screen.findByRole("button", { name: "VirusTotal kullanımını yenile" });
    await waitFor(() => expect(button).toBeDisabled());
    expect(screen.getByTestId("usage-virustotal")).toHaveTextContent(/\d\d:\d\d sonrasında yenilenebilir/);
    expect(screen.getByTestId("usage-virustotal")).toHaveTextContent("2 / 500");
    const zb = screen.getByRole("button", { name: "ZeroBounce kullanımını yenile" });
    await waitFor(() => expect(zb).toBeEnabled());
    expect(calls(VT)).toHaveLength(1);
    expect(calls(ZB)).toHaveLength(1);
    await userEvent.click(zb);
    expect(calls(ZB)).toHaveLength(2);
  });

  it("next_refresh_at gelince düğme açılır", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    open({ [LIST]: list(day(1)), [VT]: refreshed(day(2), 1) }, ["virustotal"]);
    const button = await screen.findByRole("button", { name: "VirusTotal kullanımını yenile" });
    await waitFor(() => expect(button).toBeDisabled());
    await act(async () => { await vi.advanceTimersByTimeAsync(61_000); });
    expect(button).toBeEnabled();
  });

  it("key'i olmayan provider için yenileme çağrılmaz", async () => {
    const { calls } = open({ [LIST]: list(day(1, { key_configured: false }), usage("shodan")) }, ["shodan"]);
    await screen.findByTestId("usage-shodan");
    expect(calls(VT)).toHaveLength(0);
    expect(calls(ZB)).toHaveLength(0);
  });

  it.each([
    ["provider-unreachable", 503, /ulaşılamadı/], ["provider-key-invalid", 422, /geçersiz sayıyor/], ["rate-limit", 429, /güncellenemedi/],
  ])("yenileme hatası (%s) sayfayı ve sayıları bozmaz", async (code, status, text) => {
    open({ [LIST]: list(credits(12)), [ZB]: problem(code, status) }, ["zerobounce"]);
    const row = await screen.findByTestId("usage-zerobounce");
    await waitFor(() => expect(row).toHaveTextContent(text));
    expect(row).toHaveTextContent("12 kredi kaldı");
    expect(screen.getByRole("navigation", { name: "Provider key'leri" })).toBeInTheDocument();
  });

  it("kullanım okunamazsa sayfa çalışır, yeniden denenebilir", async () => {
    const answers = [problem("authentication-unavailable", 503), problem("authentication-unavailable", 503)];
    open({ [LIST]: () => answers.shift() ?? list(day(7)), [VT]: refreshed(day(7)) }, ["virustotal"]);
    expect(await screen.findByText("Kullanım bilgisi şu an okunamıyor.")).toBeInTheDocument();
    await userEvent.click(within(screen.getByTestId("usage-panel")).getByRole("button", { name: "Yeniden dene" }));
    expect(await screen.findByText(/7 \/ 500/)).toBeInTheDocument();
  });

  it("key silinince sayılar yenilenmeden güncellenir; geç kalan yenileme eski sayıyı geri getirmez", async () => {
    let release!: (r: Response) => void;
    let deleted = false;
    const { calls } = open({
      [LIST]: () => (deleted ? list(day(0, { key_configured: false })) : list(day(9))),
      [VT]: () => new Promise<Response>((r) => (release = r)),
      "DELETE /me/provider-keys/virustotal": () => {
        deleted = true;
        return json({ provider: "virustotal", name: "virustotal", status: "not_configured", last4: null, updated_at: null, checked_at: null, server_key_configured: false });
      },
    }, ["virustotal"]);
    await screen.findByTestId("usage-virustotal");
    await userEvent.click(screen.getByRole("button", { name: /^virustotal — / }));
    const before = calls(LIST).length;
    await userEvent.click(screen.getByRole("button", { name: "Sil" }));
    await userEvent.click(screen.getByRole("button", { name: "Evet, key'i sil" }));
    await waitFor(() => expect(screen.queryByTestId("usage-virustotal")).not.toBeInTheDocument());
    expect(calls(LIST).length).toBe(before + 1);
    await act(async () => release(refreshed(day(9))));
    expect(screen.queryByTestId("usage-virustotal")).not.toBeInTheDocument();
  });
});

const dto = (ioc: string, type: string) => ({
  ioc, ioc_type: type, risk: { score: 10, level: "LOW", verdict: "LOW", reasons: [], evidence_status: "complete" },
  providers: [{ name: "VirusTotal", status: "success", data_summary: {} }], mitre: [], ai_analysis: null, meta: {}, report_id: null,
});
const PAGE = {
  "GET /me/ai-quota": json({ available: true, quota: { limit: 10, used: 0, remaining: 10, resets_at: "2027-01-01T00:00:00Z" } }),
  "GET /providers": json({ providers: [], ai_enabled: true }),
};

describe("analiz sayfası", () => {
  it("yazılan türün provider'larını gösterir; analiz bitince günceller; e-postada ZeroBounce'u dener", async () => {
    let used = 10;
    const { calls } = stubApi({
      ...PAGE, "GET /me/provider-keys": keys("virustotal", "zerobounce"),
      [LIST]: () => list(day(used), credits(5), usage("shodan")), [ZB]: refreshed(credits(4)),
      "POST /enrich": (_u, init) => {
        used += 1;
        const { ioc } = JSON.parse(String(init.body)) as { ioc: string };
        return json(dto(ioc, ioc.includes("@") ? "email" : "ipv4"));
      },
    });
    render(wrap(<AnalyzePage />));
    const strip = await screen.findByTestId("usage-strip");
    await waitFor(() => expect(strip).toHaveTextContent("IP için kullanım:VirusTotal 10/500"));
    expect(strip).not.toHaveTextContent("shodan"); // no verified key: not used
    const send = async (ioc: string) => {
      fireEvent.change(screen.getByTestId("enrich-ioc"), { target: { value: ioc } });
      await userEvent.click(screen.getByTestId("enrich-submit"));
      await waitFor(() => expect(screen.getByTestId("verdict-hero")).toHaveTextContent(ioc));
    };
    await send("198.51.100.7");
    await waitFor(() => expect(screen.getByTestId("usage-strip")).toHaveTextContent("11/500"));
    expect(calls(ZB)).toHaveLength(0);
    await send("a@example.com");
    await waitFor(() => expect(screen.getByTestId("usage-strip")).toHaveTextContent("E-posta için kullanım:ZeroBounce 4 kredi"));
    expect(calls(ZB)).toHaveLength(1);
    expect(calls(LIST)).toHaveLength(3); // open + two analyses, no polling
  });

  it("kullanım okunamazsa analiz sayfası etkilenmez", async () => {
    stubApi({ ...PAGE, "GET /me/provider-keys": keys("virustotal"), [LIST]: problem("authentication-unavailable", 503) });
    render(wrap(<AnalyzePage />));
    await waitFor(() => expect(screen.getByTestId("enrich-submit")).toBeEnabled());
    expect(screen.queryByTestId("usage-strip")).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("toplu analiz uyarısı", () => {
  it("yetmeyen provider'ı, gerekeni ve kalanı yazar; engellemez; CrowdSec için tek uyarı çıkar", async () => {
    const { calls } = stubApi({
      ...PAGE, "GET /me/provider-keys": keys("virustotal", "crowdsec"),
      [LIST]: list(day(490), usage("crowdsec", { used: 110, limit: 120, remaining: 10, period: "month" })),
      "POST /enrich/batch": json({ results: [], errors: [], summary: { total: 25, unique: 25, success: 0, failed: 0 } }),
    });
    render(wrap(<BatchAnalyzePage />));
    await waitFor(() => expect(screen.getByTestId("batch-submit")).toBeEnabled());
    const type = (n: number) => fireEvent.change(screen.getByRole("textbox"), {
      target: { value: Array.from({ length: n }, (_, i) => `45.33.32.${i + 1}`).join("\n") },
    });
    type(10);
    expect(screen.queryByTestId("batch-shortfall")).not.toBeInTheDocument();
    type(25);
    const warning = await screen.findByTestId("batch-shortfall");
    expect(warning).toHaveTextContent("VirusTotal: yaklaşık 25 sorgu gerekiyor, 10 kaldı");
    expect(warning).toHaveTextContent("crowdsec: yaklaşık 25 sorgu gerekiyor, 10 kaldı");
    expect(warning).toHaveTextContent("Bu bir tahmindir");
    expect(warning).toHaveTextContent("Önbellekte yanıtı olan IOC'ler sorgu harcamaz");
    expect(screen.queryByTestId("batch-crowdsec-quota")).not.toBeInTheDocument();
    const submit = screen.getByTestId("batch-submit");
    expect(submit).toHaveAccessibleDescription(/yetmeyebilir/);
    const before = calls(LIST).length;
    await userEvent.click(submit);
    await waitFor(() => expect(calls("POST /enrich/batch")).toHaveLength(1));
    await waitFor(() => expect(calls(LIST).length).toBe(before + 1));
  });
});

describe("Yönetici'nin kullanıcı detayı", () => {
  const admin = (more: Record<string, Reply> = {}) => stubApi({
    ...SHELL_ROUTES, "GET /admin/system": json(SYSTEM_STATUS), "GET /admin/audit": EMPTY_AUDIT,
    "GET /admin/users": json({ users: [account(), account({ id: 6, username: "boss2", role: "admin" })] }),
    "GET /admin/users/3/usage": json({
      id: 3, day: "2026-12-30", ai_comments_today: 2, providers: [{ provider: "virustotal", requests_today: 12, requests_this_month: 1340 }],
    }), ...more,
  });

  it("bugünkü ve bu ayki istekleri ve yorum sayısını gösterir", async () => {
    admin();
    renderPages(MANAGER, "/admin/users?tab=users&user=3");
    const box = await screen.findByTestId("admin-user-usage");
    expect(within(box).getByRole("row", { name: "VirusTotal 12 1.340" })).toBeInTheDocument();
    expect(box).toHaveTextContent("Bugünkü yapay zekâ yorumu: 2");
  });

  it("Sistem Yöneticisi için istek gönderilmez", async () => {
    const { calls } = admin();
    renderPages(SYSTEM, "/admin/users?tab=users&user=3");
    await screen.findByTestId("admin-user-panel");
    expect(calls("GET /admin/users/3/usage")).toHaveLength(0);
    expect(screen.queryByRole("heading", { name: "Kullanım" })).not.toBeInTheDocument();
  });

  it("okunamazsa panel çalışmaya devam eder", async () => {
    admin({ "GET /admin/users/3/usage": problem("authentication-unavailable", 503) });
    renderPages(MANAGER, "/admin/users?tab=users&user=3");
    const panel = await screen.findByTestId("admin-user-panel");
    expect(await within(panel).findByRole("alert")).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "Hesabı pasifleştir" })).toBeEnabled();
  });
});
