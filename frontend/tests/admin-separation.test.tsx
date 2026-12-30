/**
 * Yönetici ve Sistem Yöneticisi ekranlarının birbirinden ve kullanıcı
 * ekranlarından ayrılması (docs/tr/security/accounts-api-contract.md,
 * "Yönetici seviyeleri"):
 *
 *  - her rolün kendi menüsü, ana sayfası ve Ctrl+K listesi vardır;
 *  - bir role ait olmayan adres istek göndermeden ana sayfaya döner;
 *  - eski `?tab=` adresleri yeni sayfalara gider;
 *  - oturum yüklenirken hiçbir rolün menüsü görünmez, rol oturum açıkken
 *    değişirse ekran yeni role geçer.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthUser } from "@/auth/authTypes";
import { describeAdminError } from "@/auth/adminUsersApi";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { ApiError, describeError } from "@/lib/api";
import { AppRoutes } from "@/routes";
import {
  EMPTY_AUDIT, MANAGER, SHELL_ROUTES, SYSTEM, SYSTEM_STATUS, account, json, problem, renderApp, stubApi, where,
  type Reply,
} from "./support/adminHarness";

const USER: AuthUser = { username: "boss1", role: "user", email: "boss1@example.com", email_verified: true };
const ANALYST: AuthUser = { ...USER, role: "analyst" };
const BOSS = account({ id: 6, username: "boss2", role: "admin", mfa_enabled: true });
const KEYS = (own: string[]) => json({
  encryption_configured: true,
  keys: ["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"].map((provider) => ({
    provider, name: provider, status: own.includes(provider) ? "verified" : "not_configured",
    last4: own.includes(provider) ? "a1b2" : null, updated_at: null, checked_at: null, server_key_configured: false,
  })),
});

function api(users = [account(), BOSS], more: Record<string, Reply> = {}) {
  return stubApi({
    ...SHELL_ROUTES, "GET /admin/users": json({ users }), "GET /admin/audit": EMPTY_AUDIT,
    "GET /admin/system": json(SYSTEM_STATUS), "GET /me/provider-keys": KEYS([]), ...more,
  });
}
const linksIn = (name: string) =>
  within(screen.getByRole("navigation", { name })).queryAllByRole("link").map((l) => l.textContent);
const requested = (mock: ReturnType<typeof api>["mock"]) => mock.mock.calls.map(([u]) => String(u).replace(/^.*\/api\/v1/, ""));

beforeEach(() => setAccessToken("test-token"));
afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const USER_MENU = ["Kontrol Paneli", "Analiz", "Toplu", "Provider'lar", "Cache", "Duyurular", "API Key'lerim", "Hesabım", "Güvenlik"];
const MANAGER_MENU = ["Genel bakış", "Kullanıcılar", "Duyurular", "Denetim kaydı", "Hesabım", "Güvenlik"];
const SYSTEM_MENU = ["Sistem", "Yöneticiler", "Hesaplar", "Denetim kaydı", "Duyurular", "Güvenlik"];

describe("menü", () => {
  it.each([
    ["Normal Kullanıcı", USER, USER_MENU],
    ["SOC Ekip Üyesi", ANALYST, USER_MENU],
    ["Yönetici", MANAGER, MANAGER_MENU],
    ["Sistem Yöneticisi", SYSTEM, SYSTEM_MENU],
  ])("%s: sol menü, mobil menü ve Ctrl+K aynı sayfaları gösterir", async (_l, user, menu) => {
    api();
    renderApp(user);
    expect(linksIn("Primary")).toEqual(menu);
    const mobile = [...linksIn("Ana navigasyon (mobil)"), ...linksIn("Hesap bağlantıları")];
    expect(mobile).toEqual(menu.map((n) => (n === "Kontrol Paneli" ? "Ana Sayfa" : n)));
    await userEvent.keyboard("{Control>}k{/Control}");
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual(menu.map((n) => `${n}Sayfaya git`));
  });

  it.each([
    [MANAGER, "Kullanıcı Yönetimi", "manager"], [SYSTEM, "Sistem Yönetimi", "system"], [USER, "Threat Intelligence Konsolu", null],
  ])("%o: başlık ve panel rengi", (user, title, panel) => {
    api();
    const { container } = renderApp(user);
    expect(within(screen.getAllByRole("banner")[0]).getByRole("heading", { level: 1 })).toHaveTextContent(title);
    expect(container.querySelector("[data-panel]")?.getAttribute("data-panel") ?? null).toBe(panel);
  });

  it.each([MANAGER, SYSTEM])("%o: Ctrl+K analiz önermez, yalnızca sayfa bulur", async (user) => {
    api();
    renderApp(user);
    expect(screen.getAllByRole("button", { name: "Ara (Ctrl K)" })[0]).toHaveTextContent("Sayfaya git…");
    await userEvent.keyboard("{Control>}k{/Control}");
    const box = screen.getByRole("combobox", { name: "Sayfa ara" });
    expect(box).toHaveAttribute("placeholder", "Sayfa adı yazın…");
    await userEvent.type(box, "8.8.8.8");
    expect(screen.queryAllByRole("option")).toHaveLength(0);
    expect(screen.getByText("Eşleşen bir sayfa yok.")).toBeInTheDocument();
    await userEvent.keyboard("{Enter}");
    expect(where.current).toBe("/");
    await userEvent.clear(box);
    await userEvent.type(box, "denetim{Enter}");
    expect(where.current).toBe("/admin/audit");
  });
});

describe("ana sayfa", () => {
  it("Yönetici: talepler ve hesap özeti; arama ve analiz istatistiği yok", async () => {
    const { mock } = api([account({ requested_role: "analyst" }), BOSS]);
    renderApp(MANAGER);
    expect(await screen.findByTestId("admin-request-queue")).toHaveTextContent("plain1");
    expect(screen.getByTestId("admin-tiles")).toBeInTheDocument();
    expect(screen.queryByText("Bir göstergeyi araştırın")).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Bu sekmenin özeti" })).not.toBeInTheDocument();
    expect(screen.queryByRole("tab")).not.toBeInTheDocument();
    expect(requested(mock).some((p) => p.startsWith("/admin/system") || p.startsWith("/me/provider-keys"))).toBe(false);
  });

  it("Sistem Yöneticisi: sistem durumu; talep ve duyuru yazma yok", async () => {
    api([account({ requested_role: "analyst" }), BOSS]);
    renderApp(SYSTEM);
    expect(await screen.findByTestId("system-summary")).toBeInTheDocument();
    for (const gone of [/Bir göstergeyi araştırın/, /SOC talebi/, /Onayla/, /Duyuru metni/, /Yayınla/]) {
      expect(screen.queryByText(gone)).not.toBeInTheDocument();
    }
  });
});

describe("adresler", () => {
  const FORBIDDEN = [
    "/analyze", "/analyze/batch", "/providers", "/cache", "/settings/api-keys", "/settings/api-keys/guides/virustotal",
  ];
  it.each([
    ...[...FORBIDDEN, "/admin/managers", "/admin/accounts"].map((p) => [p, MANAGER] as const),
    ...[...FORBIDDEN, "/settings/account"].map((p) => [p, SYSTEM] as const),
  ])("%s %o için ana sayfaya döner, o sayfanın isteği gitmez", async (path, user) => {
    const { mock } = api();
    renderApp(user, path);
    await waitFor(() => expect(where.current).toBe("/"));
    await screen.findByTestId(user === SYSTEM ? "system-summary" : "admin-tiles");
    expect(requested(mock).filter((p) => /^\/(cache|providers|enrich|me\/provider-keys)/.test(p))).toEqual([]);
  });

  it.each([MANAGER, SYSTEM])("%o eski raporu açabilir; içinde analiz kısayolu yoktur", async (user) => {
    const { calls } = api([], { "GET /reports/r-1": problem("http-404", 404, "Rapor bulunamadı.") });
    renderApp(user, "/reports/r-1");
    expect(await screen.findByRole("alert")).toHaveTextContent("Rapor bulunamadı.");
    expect(where.current).toBe("/reports/r-1");
    expect(calls("GET /reports/r-1")).toHaveLength(1);
  });

  it.each([
    [MANAGER, "?tab=overview", "/"],
    [MANAGER, "?tab=system", "/"],
    [MANAGER, "?tab=bilinmeyen", "/"],
    [MANAGER, "?tab=users&status=pending&user=3", "/admin/users?status=pending&user=3"],
    [MANAGER, "?tab=announcement", "/announcements"],
    [MANAGER, "?tab=audit&group=mfa&page=2", "/admin/audit?group=mfa&page=2"],
    [MANAGER, "", "/admin/users"],
    [SYSTEM, "?tab=overview", "/"],
    [SYSTEM, "?tab=system", "/"],
    [SYSTEM, "?tab=announcement", "/"],
    [SYSTEM, "?tab=audit&account=3", "/admin/audit?account=3"],
    [SYSTEM, "?tab=users&q=ali", "/admin/accounts?q=ali"],
    [SYSTEM, "?tab=users&role=admin", "/admin/managers"],
    [SYSTEM, "?tab=users&user=3", "/admin/accounts?user=3"],
    [SYSTEM, "?tab=users&user=6", "/admin/managers?user=6"],
    [SYSTEM, "", "/admin/accounts"],
  ])("%o /admin/users%s → %s", async (user, query, target) => {
    api();
    renderApp(user, `/admin/users${query}`);
    await waitFor(() => expect(where.current).toBe(target));
  });

  it("oturum yokken açılan eski adres, girişten sonra sorgusuyla birlikte korunur", async () => {
    let signedIn = false;
    api([account()], {
      "POST /auth/refresh": () => (signedIn ? json({}) : problem("authentication-required", 401)),
      "POST /auth/login": () => {
        signedIn = true;
        return json({ access_token: "t", token_type: "bearer", expires_in: 900, user: MANAGER });
      },
      "GET /auth/registration": json({ registration_enabled: false, email_delivery: "configured" }),
    });
    render(<MemoryRouter initialEntries={["/admin/users?tab=audit"]}><AppRoutes /></MemoryRouter>);
    await userEvent.type(await screen.findByTestId("login-username"), "boss1");
    await userEvent.type(screen.getByTestId("login-password"), "Correct-Horse-9");
    await userEvent.click(screen.getByTestId("login-submit"));
    expect(await screen.findByTestId("audit-log")).toBeInTheDocument();
  });
});

describe("oturum ve rol değişimi", () => {
  it("oturum yüklenirken hiçbir rolün menüsü, başlığı veya Ctrl+K sayfası görünmez", async () => {
    api();
    const { container } = renderApp(null, "/", "unknown");
    expect(screen.queryAllByRole("link")).toHaveLength(0);
    expect(screen.queryByText(/Threat Intelligence|Yönetimi/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Ara/ })).not.toBeInTheDocument();
    expect(container.querySelector("[data-panel]")).toBeNull();
    await userEvent.keyboard("{Control>}k{/Control}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it.each([
    ["kullanıcı → Yönetici", USER, "/cache", MANAGER, "/", MANAGER_MENU],
    ["kullanıcı → Yönetici (ortak sayfa)", USER, "/settings/mfa", MANAGER, "/settings/mfa", MANAGER_MENU],
    ["Yönetici → kullanıcı", MANAGER, "/admin/audit", USER, "/", USER_MENU],
    ["Yönetici → SOC (ana sayfa)", MANAGER, "/", ANALYST, "/", USER_MENU],
  ])("%s", async (_l, before, path, after, target, menu) => {
    api([account()], { "GET /cache": json({ entries: 3, size_bytes: 10, ttl_hours: 24 }), "GET /me/mfa": json({ enabled: false, pending: false, recovery_codes_left: 0 }) });
    const { become } = renderApp(before, path);
    await waitFor(() => expect(where.current).toBe(path));
    become(after);
    await waitFor(() => expect(where.current).toBe(target));
    expect(linksIn("Primary")).toEqual(menu);
    if (target === "/") {
      expect(screen.queryAllByTestId("admin-tiles").length + screen.queryAllByText(/Hesaplar yükleniyor/).length)
        .toBe(after === MANAGER ? 1 : 0);
    }
  });

  describe("AuthProvider", () => {
    function start(more: Record<string, Reply> = {}) {
      const state = { me: USER as AuthUser, meStatus: 200 };
      const stub = api([account()], {
        "POST /auth/refresh": () => json({ access_token: "t2", token_type: "bearer", expires_in: 900, user: state.me }),
        "GET /auth/me": () => (state.meStatus === 200 ? json(state.me) : problem("authentication-required", state.meStatus)),
        "GET /cache": json({ entries: 3, size_bytes: 10, ttl_hours: 24 }),
        ...more,
      });
      render(<MemoryRouter initialEntries={["/cache"]}><AppRoutes /></MemoryRouter>);
      return { state, ...stub };
    }
    const comeBack = () => act(async () => { document.dispatchEvent(new Event("visibilitychange")); });

    it("sekmeye dönünce rolü yeniden okur ve yeni ekrana geçer", async () => {
      const { state } = start();
      await screen.findByTestId("cache-tiles");
      state.me = MANAGER;
      await comeBack();
      expect(await screen.findByTestId("admin-tiles")).toBeInTheDocument();
      expect(linksIn("Primary")).toEqual(MANAGER_MENU);
    });

    it("sunucu yetkiyi rol yüzünden reddederse rolü hemen yeniden okur", async () => {
      const { state } = start({ "GET /cache": () => problem("admin-analysis-not-allowed", 403) });
      state.me = USER;
      await screen.findByRole("alert");
      state.me = MANAGER;
      await userEvent.click(screen.getByRole("button", { name: /Tekrar dene/ }));
      expect(await screen.findByTestId("admin-tiles")).toBeInTheDocument();
    });

    it("token yenilenince yanıttaki hesap kullanılır", async () => {
      const answers = [problem("internal", 500), problem("authentication-required", 401)];
      const { state, calls } = start({
        "GET /cache": () => answers.shift() ?? json({ entries: 3, size_bytes: 10, ttl_hours: 24 }),
      });
      await screen.findByRole("alert");
      const before = calls("GET /auth/me").length;
      state.me = MANAGER;
      await userEvent.click(screen.getByRole("button", { name: /Tekrar dene/ }));
      expect(await screen.findByTestId("admin-tiles")).toBeInTheDocument();
      expect(calls("GET /auth/me")).toHaveLength(before);
    });

    it("arka plan kontrolü başarısız olursa oturum düşmez", async () => {
      const { state } = start();
      await screen.findByTestId("cache-tiles");
      state.meStatus = 503;
      await comeBack();
      expect(screen.getByTestId("cache-tiles")).toBeInTheDocument();
      expect(linksIn("Primary")).toEqual(USER_MENU);
    });
  });
});

describe("Yönetici sayfaları", () => {
  it("denetim süzgeçleri yalnızca Yönetici'ye açık işlemleri ister", async () => {
    const { calls } = api();
    renderApp(MANAGER, "/admin/audit");
    const log = await screen.findByTestId("audit-log");
    const groups = within(within(log).getByRole("group", { name: "İşlem türü" })).getAllByRole("button");
    expect(groups.map((g) => g.textContent)).toContain("Duyuru");
    expect(groups.map((g) => g.textContent)).not.toContain("Sistem ve duyuru");
    for (const g of groups) await userEvent.click(g);
    const sent = calls("GET /admin/audit").flatMap(({ url }) => url.searchParams.getAll("action"));
    expect(sent).toContain("announcement-set");
    expect(sent).toContain("announcement-delete");
    for (const hidden of ["registration", "ai-settings", "cache-clear", "audit-export"]) expect(sent).not.toContain(hidden);
    // Yönetici hesaplarının kayıtları Yönetici'ye gösterilmez.
    expect(within(within(log).getByLabelText("Hesap")).getAllByRole("option").map((o) => o.textContent)).toEqual(["Tüm hesaplar", "plain1"]);
  });

  it("Hesabım: önceden kayıtlı key listelenir ve silinir; kaydetme ve doğrulama yoktur", async () => {
    const { calls } = api([], {
      "GET /me/provider-keys": KEYS(["virustotal"]),
      "DELETE /me/provider-keys/virustotal": json({
        provider: "virustotal", name: "virustotal", status: "not_configured", last4: null, updated_at: null, checked_at: null, server_key_configured: false,
      }),
    });
    renderApp(MANAGER, "/settings/account");
    const section = await screen.findByTestId("account-stored-keys");
    expect(within(section).getAllByRole("listitem")).toHaveLength(1);
    expect(section).toHaveTextContent("a1b2");
    expect(within(section).queryByRole("textbox")).not.toBeInTheDocument();
    expect(within(section).queryByRole("button", { name: /kaydet|doğrula/i })).not.toBeInTheDocument();
    await userEvent.click(within(section).getByRole("button", { name: "virustotal key'ini sil" }));
    expect(calls("DELETE /me/provider-keys/virustotal")).toHaveLength(0);
    await userEvent.click(within(section).getByRole("button", { name: "Evet, sil" }));
    expect(await within(section).findByRole("status")).toHaveTextContent("virustotal key'i silindi.");
    expect(within(section).queryByRole("listitem")).not.toBeInTheDocument();
  });

  it("kayıtlı key yoksa bölüm hiç görünmez; kullanıcıda istek de gitmez", async () => {
    const { calls } = api();
    const { unmount } = renderApp(MANAGER, "/settings/account");
    await waitFor(() => expect(calls("GET /me/provider-keys")).toHaveLength(1));
    expect(screen.queryByTestId("account-stored-keys")).not.toBeInTheDocument();
    unmount();
    renderApp(USER, "/settings/account");
    await screen.findByTestId("account-identity");
    expect(calls("GET /me/provider-keys")).toHaveLength(1);
  });
});

describe("Sistem Yöneticisi sayfaları", () => {
  const open = async (path: string, more: Record<string, Reply> = {}, users = [account({ requested_role: "analyst" }), BOSS]) => {
    const stub = api(users, more);
    renderApp(SYSTEM, path);
    return { ...stub, panel: await screen.findByTestId("admin-user-panel") };
  };
  const names = (panel: HTMLElement) => within(panel).getAllByRole("button").map((b) => b.getAttribute("aria-label") ?? b.textContent);
  const click = (scope: HTMLElement, name: string) => userEvent.click(within(scope).getByRole("button", { name }));

  it("Hesaplar: yalnızca user/analyst; yalnızca Yönetici yap ve Hesabı sil; SOC talebi görünmez", async () => {
    const { panel } = await open("/admin/accounts?user=3");
    expect(screen.queryByTestId("admin-user-boss2")).not.toBeInTheDocument();
    expect(names(panel)).toEqual(["Paneli kapat", "Yönetici yap", "Tümünü denetim kaydında gör →", "Hesabı sil"]);
    expect(within(panel).queryByRole("radio")).not.toBeInTheDocument();
    expect(screen.queryByText(/SOC talebi|Talep var|olmak istiyor/)).not.toBeInTheDocument();
  });

  it("Yönetici yap: onay analiz ve MFA'yı söyler; Vazgeç istek göndermez; sonra hesap listeden çıkar", async () => {
    const { panel, calls } = await open("/admin/accounts?user=3", {
      "POST /admin/users/3/role": json(account({ role: "admin" })),
    });
    await click(panel, "Yönetici yap");
    const box = within(panel).getByTestId("admin-promote-confirm");
    expect(box).toHaveTextContent(/artık analiz yapamaz/);
    expect(box).toHaveTextContent(/iki aşamalı doğrulama \(MFA\) kurması gerekir/);
    await click(box, "Vazgeç");
    expect(calls("POST /admin/users/3/role")).toHaveLength(0);
    expect(within(panel).getByRole("button", { name: "Yönetici yap" })).toHaveFocus();
    await click(panel, "Yönetici yap");
    await click(within(panel).getByTestId("admin-promote-confirm"), "Evet, Yönetici yap");
    await waitFor(() => expect(screen.getByTestId("admin-users-notice")).toHaveTextContent("plain1 artık Yönetici."));
    expect(JSON.parse(String(calls("POST /admin/users/3/role")[0].init.body))).toEqual({ role: "admin" });
    expect(screen.queryByTestId("admin-user-plain1")).not.toBeInTheDocument();
    expect(where.current).toBe("/admin/accounts");
    expect(screen.getByTestId("admin-users-notice")).toHaveFocus();
  });

  it("Yöneticiler: yönetim işlemleri ve görevden alma", async () => {
    const { panel, calls } = await open("/admin/managers?user=6", {
      "POST /admin/users/6/role": json({ ...BOSS, role: "analyst" }),
    });
    expect(screen.queryByTestId("admin-user-plain1")).not.toBeInTheDocument();
    for (const name of ["Oturumları kapat", "Parola sıfırlama e-postası gönder", "MFA'yı sıfırla", "Hesabı pasifleştir", "Hesabı sil"]) {
      expect(within(panel).getByRole("button", { name })).toBeEnabled();
    }
    expect(within(panel).queryByRole("button", { name: "Yönetici yap" })).not.toBeInTheDocument();
    await userEvent.click(within(panel).getByRole("radio", { name: "SOC Ekip Üyesi" }));
    await click(panel, "Görevden al");
    await click(panel, "Evet, görevden al");
    await waitFor(() => expect(screen.getByTestId("admin-users-notice")).toHaveTextContent("boss2 görevden alındı; yeni rolü SOC Ekip Üyesi."));
    expect(JSON.parse(String(calls("POST /admin/users/6/role")[0].init.body))).toEqual({ role: "analyst" });
    expect(screen.queryByTestId("admin-user-boss2")).not.toBeInTheDocument();
  });

  it("silme penceresi: arka plan kapalı, Tab içeride kalır, Esc ve Vazgeç odağı düğmeye döndürür", async () => {
    const { panel } = await open("/admin/accounts?user=3");
    const opener = within(panel).getByRole("button", { name: "Hesabı sil" });
    for (const close of ["Escape", "Vazgeç"]) {
      await userEvent.click(opener);
      const dialog = screen.getByRole("dialog", { name: /silinsin mi/ });
      // Outside the glass panel, on the page itself.
      expect(panel).not.toContainElement(dialog);
      expect(panel.closest("[inert]")).not.toBeNull();
      expect(dialog.closest("[inert]")).toBeNull();

      expect(within(dialog).getByRole("textbox")).toHaveFocus();
      await userEvent.tab();
      expect(within(dialog).getByRole("button", { name: "Vazgeç" })).toHaveFocus();
      await userEvent.tab(); // "Kalıcı olarak sil" is disabled: wraps
      expect(within(dialog).getByRole("checkbox")).toHaveFocus();
      await userEvent.tab({ shift: true });
      expect(within(dialog).getByRole("button", { name: "Vazgeç" })).toHaveFocus();
      await userEvent.keyboard("{Control>}k{/Control}");
      expect(screen.getAllByRole("dialog")).toHaveLength(1);

      if (close === "Escape") await userEvent.keyboard("{Escape}");
      else await click(dialog, close);
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
      expect(document.querySelector("[inert]")).toBeNull();
      await waitFor(() => expect(opener).toHaveFocus());
    }
  });

  it("silme: reddedilince neden yazar ve odak düğmeye döner; başarıda odak sonuçtadır", async () => {
    const answers = [problem("rate-limit", 429, "x", { retry_after_seconds: 5 }), json({ deleted: true, id: 3 })];
    const { panel } = await open("/admin/accounts?user=3", { "DELETE /admin/users/3": () => answers.shift()! });
    const opener = within(panel).getByRole("button", { name: "Hesabı sil" });
    const submit = async () => {
      await userEvent.click(opener);
      await userEvent.type(screen.getByRole("textbox", { name: /Onay için/ }), "plain1{Enter}");
    };
    await submit();
    expect(await within(panel).findByRole("alert")).toHaveTextContent("5 saniye");
    await waitFor(() => expect(opener).toHaveFocus());
    await submit();
    await waitFor(() => expect(screen.getByTestId("admin-users-notice")).toHaveTextContent("plain1: hesap silindi."));
    expect(screen.getByTestId("admin-users-notice")).toHaveFocus();
    expect(document.querySelector("[inert]")).toBeNull();
  });

  it.each([[false, ""], [true, "?release_username=true"]])("silme: adı serbest bırak=%s", async (release, query) => {
    const { panel, mock } = await open("/admin/accounts?user=3", { "DELETE /admin/users/3": json({ deleted: true, id: 3 }) });
    await click(panel, "Hesabı sil");
    const dialog = screen.getByRole("dialog", { name: /plain1 hesabı silinsin mi/ });
    expect(dialog).toHaveTextContent("Kullanıcı adı 24 saat boyunca kullanılamaz.");
    const box = within(dialog).getByRole("checkbox", { name: "Kullanıcı adını hemen serbest bırak" });
    expect(box).not.toBeChecked();
    if (release) await userEvent.click(box);
    await userEvent.type(within(dialog).getByRole("textbox"), "plain1");
    await click(dialog, "Kalıcı olarak sil");
    await waitFor(() => expect(screen.queryByTestId("admin-user-plain1")).not.toBeInTheDocument());
    expect(requested(mock).filter((p) => p.startsWith("/admin/users/3"))).toEqual([`/admin/users/3${query}`]);
  });

  it.each([
    ["MFA'lı etkin Yönetici var", true, [BOSS], null],
    ["Yönetici yok", true, [account()], /Etkin bir Yönetici yok/],
    ["Yönetici pasif", true, [{ ...BOSS, is_active: false }], /Etkin bir Yönetici yok/],
    ["Yönetici MFA'sız", true, [{ ...BOSS, mfa_enabled: false }], /MFA'sı açık etkin bir Yönetici yok/],
    ["Yönetici MFA'sız, zorunluluk kapalı", false, [{ ...BOSS, mfa_enabled: false }], null],
    ["Yönetici yok, zorunluluk kapalı", false, [], /Etkin bir Yönetici yok/],
  ])("uyarı: %s", async (_l, required, users, text) => {
    for (const path of ["/", "/admin/managers", "/admin/accounts"]) {
      const { calls } = api(users, { "GET /admin/system": json({ ...SYSTEM_STATUS, admin_mfa_required: required }) });
      const { unmount } = renderApp(SYSTEM, path);
      if (text) {
        const warning = await screen.findByTestId("manager-missing");
        expect(warning).toHaveTextContent(text);
        expect(warning).toHaveTextContent("SOC talepleri ve duyurular bekler");
      } else {
        await waitFor(() => expect(calls("GET /admin/users").length * calls("GET /admin/system").length).toBeGreaterThan(0));
        await act(async () => { await new Promise((r) => setTimeout(r, 20)); });
        expect(screen.queryByTestId("manager-missing")).not.toBeInTheDocument();
      }
      unmount();
    }
  });
});

describe("hata metinleri", () => {
  const err = (code: string) =>
    new ApiError("raw", 403, { type: `https://errors.ioc-enricher.local/${code}`, title: code, status: 403, detail: "raw" });
  it("manager-admin-required", () =>
    expect(describeAdminError(err("manager-admin-required"))).toBe("Bu işlemi yalnızca Yönetici yapabilir."));
  it.each([describeAdminError, describeError])("admin-analysis-not-allowed", (describeIt) =>
    expect(describeIt(err("admin-analysis-not-allowed"))).toBe("Yönetici hesapları analiz yapamaz, API key kaydedemez ve doğrulayamaz."));
});
