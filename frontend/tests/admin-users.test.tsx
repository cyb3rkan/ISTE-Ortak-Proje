/**
 * Yönetici sayfaları — sözleşme:
 * docs/tr/security/accounts-api-contract.md (+ mfa_enabled, last_login_at,
 * GET /admin/audit filtreleri, target_username / target_exists).
 *
 *  - Yalnızca Yönetici oturumu istek gönderir; diğer roller bilgi mesajı görür.
 *  - Filtreler, sayfa ve açık hesap adreste tutulur. Filtre değişince ilk
 *    sayfaya dönülür. Eski `?tab=…` adresleri yeni sayfalara gider; testlerin
 *    çoğu bu yüzden hâlâ eski adresle açılır.
 *  - SOC talebi kısa bir onay ister; işlem sürerken düğmeler kilitlenir, hata
 *    olursa satır eski haline döner.
 *  - Masaüstünde tablo + sağ panel, telefonda kart + tam ekran panel. Esc
 *    paneli kapatır, odak açıldığı satıra döner.
 *  - Kendi hesabı ve (Sistem Yöneticisi değilse) admin hesapları kilitlidir.
 *  - Denetim kaydı yerel güne göre gruplanır (Türkiye 00:30 kaydı o güne düşer).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import type { ReactNode } from "react";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AdminUser, AuditEntry, AuthContextValue, AuthUser } from "@/auth/authTypes";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { Sidebar } from "@/components/layout/Sidebar";
import { localDayRangeToUtc } from "@/lib/adminAudit";
import { pageRoutes } from "@/routes";

const BOOTSTRAP: AuthUser = { username: "admin", role: "admin", admin_level: "system" };
const STORED_ADMIN: AuthUser = { username: "boss1", role: "admin", admin_level: "manager", email: "boss1@example.com", email_verified: true };

function user(over: Partial<AdminUser>): AdminUser {
  return {
    id: 1, username: "ayse", email: "ayse@example.com", role: "user",
    email_verified: true, is_active: true, requested_role: null,
    created_at: "2026-10-31T01:57:04Z", mfa_enabled: false, last_login_at: "2026-12-20T09:00:00Z",
    ...over,
  };
}

function entry(over: Partial<AuditEntry>): AuditEntry {
  return {
    id: 1, at: "2026-12-26T10:00:00Z", actor: "admin", actor_account_id: null,
    target_id: 3, action: "role", detail: "user->analyst", target_username: "plain1", target_exists: true,
    ...over,
  };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function problem(code: string, status: number, detail: string): Response {
  return new Response(
    JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail }),
    { status, headers: { "content-type": "application/problem+json" } },
  );
}

function auditPage(entries: AuditEntry[], total = entries.length, offset = 0, limit = 20) {
  return json({ entries, total, limit, offset });
}

/** Routes by path so the order of parallel requests does not matter. */
type Handler = (url: URL, init: RequestInit) => Response | Promise<Response>;
let handlers: Array<{ match: (url: URL, init: RequestInit) => boolean; reply: Handler; once: boolean }> = [];
const fetchMock = vi.fn();

function on(match: (url: URL, init: RequestInit) => boolean, reply: Handler | Response, once = true) {
  handlers.push({ match, reply: reply instanceof Response ? () => reply.clone() : reply, once });
}
const isUsers = (u: URL, i: RequestInit) => u.pathname.endsWith("/admin/users") && (i.method ?? "GET") === "GET";
const isAudit = (u: URL) => u.pathname.endsWith("/admin/audit");

function calls(pred: (u: URL, i: RequestInit) => boolean): Array<[URL, RequestInit]> {
  return fetchMock.mock.calls
    .map(([u, i]) => [new URL(String(u), "http://localhost"), (i ?? {}) as RequestInit] as [URL, RequestInit])
    .filter(([u, i]) => pred(u, i));
}

function authAs(account: AuthUser | null): AuthContextValue {
  return {
    status: account ? "authenticated" : "anonymous", user: account,
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "test-token",
  };
}

let location = "";
function LocationProbe() {
  const loc = useLocation();
  location = `${loc.pathname}${loc.search}`;
  return null;
}

function renderPage(account: AuthUser | null, path = "/admin/users", ui: ReactNode = <Routes>{pageRoutes}</Routes>) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthContext.Provider value={authAs(account)}>
        <Routes>
          <Route path="*" element={<>{ui}<LocationProbe /></>} />
        </Routes>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

function search(): URLSearchParams {
  return new URLSearchParams(location.split("?")[1] ?? "");
}

function setViewport(desktop: boolean) {
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: desktop, media: query, onchange: null,
    addEventListener: () => undefined, removeEventListener: () => undefined,
    addListener: () => undefined, removeListener: () => undefined, dispatchEvent: () => false,
  }));
}

const ORIGINAL_TZ = process.env.TZ;

beforeEach(() => {
  handlers = [];
  location = "";
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (raw: string, init: RequestInit = {}) => {
    const url = new URL(String(raw), "http://localhost");
    const i = handlers.findIndex((h) => h.match(url, init));
    if (i < 0) throw new Error(`unexpected request: ${init.method ?? "GET"} ${url.pathname}${url.search}`);
    const h = handlers[i];
    if (h.once) handlers.splice(i, 1);
    return h.reply(url, init);
  });
  vi.stubGlobal("fetch", fetchMock);
  setViewport(true);
  setAccessToken("test-token");
});

afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
  if (ORIGINAL_TZ === undefined) delete process.env.TZ;
  else process.env.TZ = ORIGINAL_TZ;
});

// ---------------------------------------------------------------------------------------

describe("erişim", () => {
  it.each([
    ["Normal Kullanıcı", { username: "u", role: "user" }],
    ["SOC Ekip Üyesi", { username: "s", role: "analyst" }],
  ])("%s için istek göndermez ve bilgi gösterir", (_label, account) => {
    renderPage(account);
    expect(screen.getByText("Bu sayfa yalnızca Yönetici rolüne açıktır.")).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("navigasyonda Kullanıcılar bağlantısı yalnızca Yönetici'ye görünür", () => {
    const { unmount } = renderPage({ username: "u", role: "user" }, "/", <Sidebar />);
    expect(screen.queryByRole("link", { name: "Kullanıcılar" })).not.toBeInTheDocument();
    unmount();
    renderPage(STORED_ADMIN, "/", <Sidebar />);
    expect(screen.getByRole("link", { name: "Kullanıcılar" })).toHaveAttribute("href", "/admin/users");
  });

  it("backend 403 dönerse listeyi göstermez, hatayı gösterir", async () => {
    on(isUsers, problem("forbidden", 403, "Bu işlem için yönetici rolü gerekli."));
    renderPage(STORED_ADMIN);
    expect(await screen.findByRole("alert")).toHaveTextContent("yönetici rolü gerekli");
    expect(screen.queryByTestId("admin-users-search")).not.toBeInTheDocument();
  });

  it("beklenmeyen yanıt şeklini reddeder", async () => {
    on(isUsers, json({ users: [{ id: "x" }] }));
    renderPage(STORED_ADMIN);
    expect(await screen.findByText(/beklenmeyen bir kullanıcı yanıtı/)).toBeInTheDocument();
  });
});

describe("genel bakış", () => {
  const USERS = [
    user({ id: 1, username: "plain1" }),
    user({ id: 2, username: "soc1", requested_role: "analyst" }),
    user({ id: 3, username: "off1", is_active: false }),
    user({ id: 4, username: "new1", email_verified: false }),
    user({ id: 5, username: "analyst1", role: "analyst" }),
  ];

  it("sayaçları, talep kuyruğunu ve son hareketleri gösterir", async () => {
    on(isUsers, json({ users: USERS }));
    on(isAudit, auditPage([entry({ id: 9, action: "mfa-throttled", target_username: "plain1" })], 1, 0, 6));
    renderPage(STORED_ADMIN, "/");

    const tiles = await screen.findByTestId("admin-tiles");
    expect(within(tiles).getByRole("button", { name: /Bekleyen SOC talebi\s*1/ })).toBeInTheDocument();
    expect(within(tiles).getByRole("button", { name: /Toplam hesap\s*5/ })).toBeInTheDocument();
    expect(within(tiles).getByRole("button", { name: /Pasif hesap\s*1/ })).toBeInTheDocument();
    expect(within(tiles).getByRole("button", { name: /E-postası doğrulanmamış\s*1\s*Giriş yapamıyor/ })).toBeInTheDocument();

    const queue = screen.getByTestId("admin-request-queue");
    expect(within(queue).getByText("soc1")).toBeInTheDocument();
    expect(within(queue).queryByText("plain1")).not.toBeInTheDocument();

    const recent = await screen.findByTestId("admin-recent");
    expect(within(recent).getByText("MFA deneme sınırı")).toBeInTheDocument();
    expect(within(recent).getByText("Güvenlik olayı")).toBeInTheDocument();
    expect(calls((u) => isAudit(u))[0][0].search).toBe("?limit=6&offset=0");
  });

  it("sayaca tıklayınca Kullanıcılar sayfasına o filtreyle gider", async () => {
    on(isUsers, json({ users: USERS }), false);
    on(isAudit, auditPage([]), false);
    renderPage(STORED_ADMIN, "/");
    await userEvent.click(await screen.findByRole("button", { name: /Pasif hesap/ }));
    expect(location).toBe("/admin/users?status=inactive");
    expect(search().get("status")).toBe("inactive");
    expect(await screen.findByTestId("admin-user-off1")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-plain1")).not.toBeInTheDocument();
  });

  it("son hareketler yüklenemezse yalnızca o bölüm hata gösterir; boşsa boş durum", async () => {
    on(isUsers, json({ users: USERS }));
    on(isAudit, problem("unavailable", 503, "Hesap işlemleri geçici olarak kullanılamıyor."));
    renderPage(STORED_ADMIN, "/");
    const recent = await screen.findByTestId("admin-recent");
    expect(await within(recent).findByRole("alert")).toHaveTextContent("geçici olarak kullanılamıyor");
    expect(screen.getByTestId("admin-request-queue")).toBeInTheDocument();

    on(isAudit, auditPage([]));
    await userEvent.click(within(recent).getByRole("button", { name: /Tekrar dene/ }));
    expect(await within(recent).findByText("Henüz kayıt yok.")).toBeInTheDocument();
  });

  it("talep yoksa kuyrukta boş durum gösterir", async () => {
    on(isUsers, json({ users: [user({ id: 1, username: "plain1" })] }));
    on(isAudit, auditPage([]));
    renderPage(STORED_ADMIN, "/");
    expect(await within(await screen.findByTestId("admin-request-queue")).findByText("Onay bekleyen talep yok.")).toBeInTheDocument();
  });
});

describe("SOC talebi kararı", () => {
  it("onay ister; işlem sürerken kilitler; yalnızca backend yanıtını yansıtır", async () => {
    on(isUsers, json({ users: [user({ id: 2, username: "soc1", requested_role: "analyst" })] }));
    on(isAudit, auditPage([]), false);
    renderPage(STORED_ADMIN, "/");
    const queue = await screen.findByTestId("admin-request-queue");

    await userEvent.click(within(queue).getByRole("button", { name: "Onayla" }));
    expect(within(queue).getByText(/soc1 SOC Ekip Üyesi olsun mu\?/)).toBeInTheDocument();
    expect(calls((u) => u.pathname.endsWith("/role-request"))).toHaveLength(0);

    let release!: (r: Response) => void;
    on((u) => u.pathname.endsWith("/admin/users/2/role-request"), () => new Promise<Response>((r) => { release = r; }));
    await userEvent.click(within(queue).getByRole("button", { name: "Evet, onayla" }));
    expect(within(queue).getByRole("button", { name: "Evet, onayla" })).toBeDisabled();
    expect(within(queue).getByRole("button", { name: "Vazgeç" })).toBeDisabled();

    const [, init] = calls((u) => u.pathname.endsWith("/role-request"))[0];
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ decision: "approve" });

    await act(async () => release(json(user({ id: 2, username: "soc1", role: "analyst", requested_role: null }))));
    expect(await screen.findByTestId("admin-users-notice")).toHaveTextContent("soc1: SOC talebi onaylandı.");
    expect(within(screen.getByTestId("admin-request-queue")).queryByText("soc1")).not.toBeInTheDocument();
  });

  it("Vazgeç istek göndermez", async () => {
    on(isUsers, json({ users: [user({ id: 2, username: "soc1", requested_role: "analyst" })] }));
    on(isAudit, auditPage([]), false);
    renderPage(STORED_ADMIN, "/");
    const queue = await screen.findByTestId("admin-request-queue");
    await userEvent.click(within(queue).getByRole("button", { name: "Reddet" }));
    expect(within(queue).getByText(/soc1 talebi reddedilsin mi\?/)).toBeInTheDocument();
    await userEvent.click(within(queue).getByRole("button", { name: "Vazgeç" }));
    expect(within(queue).getByRole("button", { name: "Reddet" })).toBeEnabled();
    expect(calls((u) => u.pathname.endsWith("/role-request"))).toHaveLength(0);
  });

  it("hata olursa satır eski haline döner ve hata gösterilir", async () => {
    on(isUsers, json({ users: [user({ id: 2, username: "soc1", requested_role: "analyst" })] }));
    on(isAudit, auditPage([]), false);
    renderPage(STORED_ADMIN, "/");
    const queue = await screen.findByTestId("admin-request-queue");
    on((u) => u.pathname.endsWith("/role-request"), problem("no-pending-request", 409, "Bu hesap için bekleyen bir rol talebi yok."));
    await userEvent.click(within(queue).getByRole("button", { name: "Reddet" }));
    await userEvent.click(within(queue).getByRole("button", { name: "Evet, reddet" }));
    expect(await within(queue).findByRole("alert")).toHaveTextContent("bekleyen bir rol talebi yok");
    expect(within(queue).getByRole("button", { name: "Onayla" })).toBeEnabled();
    expect(within(queue).getByRole("button", { name: "Reddet" })).toBeEnabled();
    expect(within(queue).getByText("soc1")).toBeInTheDocument();
  });
});

describe("kullanıcılar", () => {
  it("tabloda rol, durum, MFA ve son girişi gösterir", async () => {
    on(isUsers, json({ users: [
      user({ id: 1, username: "plain1", mfa_enabled: true }),
      user({ id: 2, username: "never1", last_login_at: null }),
    ] }));
    renderPage(STORED_ADMIN, "/admin/users?tab=users");
    const table = await screen.findByRole("table", { name: "Hesaplar" });
    const row = within(table).getByTestId("admin-user-plain1");
    expect(row).toHaveTextContent("MFA açık");
    expect(within(table).getByTestId("admin-user-never1")).toHaveTextContent("Kayıt yok");
    expect(within(table).getByTestId("admin-user-never1")).toHaveTextContent("MFA kapalı");
  });

  it("arama ve filtreler adrese yazılır; adresten geri yüklenir", async () => {
    on(isUsers, json({ users: [
      user({ id: 7, username: "ayse", email: "ayse@example.com" }),
      user({ id: 8, username: "mehmet", email: "m.kaya@example.com", is_active: false }),
      user({ id: 9, username: "zeynep", requested_role: "analyst" }),
    ] }), false);
    const { unmount } = renderPage(STORED_ADMIN, "/admin/users?tab=users");
    await screen.findByTestId("admin-user-ayse");

    await userEvent.type(screen.getByTestId("admin-users-search"), "KAYA");
    expect(screen.getByTestId("admin-user-mehmet")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-ayse")).not.toBeInTheDocument();
    expect(screen.getByTestId("admin-users-filtered")).toHaveTextContent("1 / 3 hesap");
    expect(search().get("q")).toBe("KAYA");

    await userEvent.clear(screen.getByTestId("admin-users-search"));
    await userEvent.click(screen.getByRole("button", { name: /Talep var/ }));
    expect(search().get("status")).toBe("pending");
    expect(screen.getByTestId("admin-user-zeynep")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-mehmet")).not.toBeInTheDocument();

    await userEvent.click(within(screen.getByRole("group", { name: "Rol" })).getByRole("button", { name: "SOC Ekip Üyesi" }));
    expect(search().get("role")).toBe("analyst");
    expect(screen.getByText("Bu filtrelere uyan hesap yok.")).toBeInTheDocument();
    unmount();

    renderPage(STORED_ADMIN, "/admin/users?tab=users&status=inactive&q=kaya");
    expect(await screen.findByTestId("admin-user-mehmet")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-zeynep")).not.toBeInTheDocument();
    expect(screen.getByTestId("admin-users-search")).toHaveValue("kaya");
  });

  it("sayfalar; sayfa adreste tutulur, filtre değişince ilk sayfaya döner", async () => {
    const many = Array.from({ length: 30 }, (_, i) => user({ id: i + 1, username: `u${String(i + 1).padStart(2, "0")}` }));
    on(isUsers, json({ users: many }));
    renderPage(STORED_ADMIN, "/admin/users?tab=users");
    await screen.findByTestId("admin-user-u01");
    expect(screen.getByText("1–25 / 30")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Sonraki sayfa" }));
    expect(search().get("page")).toBe("2");
    expect(screen.getByTestId("admin-user-u30")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-u01")).not.toBeInTheDocument();

    await userEvent.type(screen.getByTestId("admin-users-search"), "u0");
    expect(search().get("page")).toBeNull();
    expect(screen.getByTestId("admin-user-u01")).toBeInTheDocument();
  });

  it("panel klavyeyle açılır; Esc kapatır ve odak satıra döner; hesap adreste tutulur", async () => {
    on(isUsers, json({ users: [user({ id: 3, username: "plain1" })] }));
    on(isAudit, auditPage([]), false);
    renderPage(STORED_ADMIN, "/admin/users?tab=users");
    const opener = await screen.findByRole("button", { name: "plain1 ayrıntılarını aç" });
    opener.focus();
    await userEvent.keyboard("{Enter}");
    const panel = await screen.findByTestId("admin-user-panel");
    expect(within(panel).getByRole("heading", { name: "plain1" })).toBeInTheDocument();
    expect(search().get("user")).toBe("3");

    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByTestId("admin-user-panel")).not.toBeInTheDocument());
    expect(search().get("user")).toBeNull();
    expect(screen.getByRole("button", { name: "plain1 ayrıntılarını aç" })).toHaveFocus();
  });

  it("panelde hesabın hareketleri: ona yapılanlar ve onun yaptıkları", async () => {
    on(isUsers, json({ users: [user({ id: 3, username: "plain1" })] }));
    on(isAudit, auditPage([
      entry({ id: 2, action: "role-request-submitted", actor: "plain1", actor_account_id: 3, target_id: 3 }),
      entry({ id: 1, action: "role", actor: "admin", actor_account_id: null, target_id: 3 }),
    ], 2, 0, 10));
    renderPage(STORED_ADMIN, "/admin/users?tab=users&user=3");
    const activity = await screen.findByTestId("admin-user-activity");
    expect(await within(activity).findByText("SOC talebi gönderildi")).toBeInTheDocument();
    expect(within(activity).getByText("Yaptığı")).toBeInTheDocument();
    expect(within(activity).getByText("Ona yapılan")).toBeInTheDocument();
    const [url] = calls((u) => isAudit(u))[0];
    expect(url.searchParams.get("account_id")).toBe("3");
  });

  it("panel başka hesaba geçince kaydedilmemiş rol seçimi ve açık SOC onayı taşınmaz", async () => {
    on(isUsers, json({ users: [
      user({ id: 3, username: "plain1" }),
      user({ id: 4, username: "plain2" }),
      user({ id: 6, username: "req1", requested_role: "analyst" }),
      user({ id: 7, username: "req2", requested_role: "analyst" }),
    ] }));
    on(isAudit, auditPage([]), false);
    renderPage(STORED_ADMIN, "/admin/users?tab=users&user=3");
    let panel = await screen.findByTestId("admin-user-panel");

    // plain1 için SOC Ekip Üyesi seçilir ama kaydedilmez; aynı role sahip plain2'ye geçilir.
    await userEvent.click(within(panel).getByRole("radio", { name: "SOC Ekip Üyesi" }));
    await userEvent.click(screen.getByRole("button", { name: "plain2 ayrıntılarını aç" }));
    panel = await screen.findByTestId("admin-user-panel");
    await within(panel).findByRole("heading", { name: "plain2" });
    expect(within(panel).getByRole("radio", { name: "Normal Kullanıcı" })).toBeChecked();
    expect(within(panel).getByRole("radio", { name: "SOC Ekip Üyesi" })).not.toBeChecked();
    expect(within(panel).getByRole("button", { name: "Rolü kaydet" })).toBeDisabled();

    // req1 için açılan onay sorusu req2'ye geçmez.
    await userEvent.click(screen.getByRole("button", { name: "req1 ayrıntılarını aç" }));
    panel = await screen.findByTestId("admin-user-panel");
    await userEvent.click(within(within(panel).getByTestId("role-request")).getByRole("button", { name: "Onayla" }));
    expect(within(panel).getByRole("button", { name: "Evet, onayla" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "req2 ayrıntılarını aç" }));
    panel = await screen.findByTestId("admin-user-panel");
    await within(panel).findByRole("heading", { name: "req2" });
    expect(within(panel).queryByRole("button", { name: "Evet, onayla" })).not.toBeInTheDocument();
    expect(calls((u) => u.pathname.includes("/role"))).toHaveLength(0);
  });

  it("panelden rol atar ve pasifleştirme onay ister", async () => {
    on(isUsers, json({ users: [user({ id: 3, username: "plain1" })] }));
    on(isAudit, auditPage([]), false);
    renderPage(STORED_ADMIN, "/admin/users?tab=users&user=3");
    const panel = await screen.findByTestId("admin-user-panel");

    on((u) => u.pathname.endsWith("/admin/users/3/role"), json(user({ id: 3, username: "plain1", role: "analyst" })));
    await userEvent.click(within(panel).getByRole("radio", { name: "SOC Ekip Üyesi" }));
    await userEvent.click(within(panel).getByRole("button", { name: "Rolü kaydet" }));
    expect(JSON.parse(String(calls((u) => u.pathname.endsWith("/role"))[0][1].body))).toEqual({ role: "analyst" });
    expect(await screen.findByTestId("admin-users-notice")).toHaveTextContent("plain1: rol SOC Ekip Üyesi olarak güncellendi.");

    await userEvent.click(within(panel).getByRole("button", { name: "Hesabı pasifleştir" }));
    expect(within(panel).getByTestId("admin-deactivate-confirm")).toHaveTextContent("plain1 pasifleştirilsin mi?");
    await userEvent.click(within(panel).getByRole("button", { name: "Vazgeç" }));
    expect(calls((u) => u.pathname.endsWith("/status"))).toHaveLength(0);

    on((u) => u.pathname.endsWith("/admin/users/3/status"), json(user({ id: 3, username: "plain1", role: "analyst", is_active: false })));
    await userEvent.click(within(panel).getByRole("button", { name: "Hesabı pasifleştir" }));
    await userEvent.click(within(panel).getByRole("button", { name: "Evet, pasifleştir" }));
    expect(JSON.parse(String(calls((u) => u.pathname.endsWith("/status"))[0][1].body))).toEqual({ is_active: false });
    expect(await within(screen.getByTestId("admin-user-plain1")).findByText("Pasif")).toBeInTheDocument();
  });

  it("backend reddederse panelde hatayı gösterir, durumu değiştirmez", async () => {
    on(isUsers, json({ users: [user({ id: 4, username: "plain1" })] }));
    on(isAudit, auditPage([]), false);
    on((u) => u.pathname.endsWith("/usage"), json({ id: 4, day: "2026-12-30", providers: [], ai_comments_today: 0 }));
    renderPage(STORED_ADMIN, "/admin/users?tab=users&user=4");
    const panel = await screen.findByTestId("admin-user-panel");
    on((u) => u.pathname.endsWith("/status"), problem("admin-protected", 403, "Yönetici hesaplarını yalnızca başlangıç yöneticisi değiştirebilir."));
    await userEvent.click(within(panel).getByRole("button", { name: "Hesabı pasifleştir" }));
    await userEvent.click(within(panel).getByRole("button", { name: "Evet, pasifleştir" }));
    expect(await within(panel).findByRole("alert")).toHaveTextContent("yalnızca Sistem Yöneticisi");
    expect(within(screen.getByTestId("admin-user-plain1")).getByText("Etkin")).toBeInTheDocument();
  });

  it("silme, kullanıcı adı yazılınca açılır; Vazgeç istek göndermez", async () => {
    on(isUsers, json({ users: [user({ id: 7, username: "ayse" })] }));
    on(isAudit, auditPage([]), false);
    renderPage(BOOTSTRAP, "/admin/users?tab=users&user=7");
    const panel = await screen.findByTestId("admin-user-panel");

    await userEvent.click(within(panel).getByRole("button", { name: "Hesabı sil" }));
    let dialog = screen.getByRole("dialog", { name: /ayse hesabı silinsin mi/ });
    await userEvent.click(within(dialog).getByRole("button", { name: "Vazgeç" }));
    expect(screen.queryByRole("dialog", { name: /silinsin mi/ })).not.toBeInTheDocument();

    await userEvent.click(within(panel).getByRole("button", { name: "Hesabı sil" }));
    dialog = screen.getByRole("dialog", { name: /ayse hesabı silinsin mi/ });
    const confirm = within(dialog).getByRole("button", { name: "Kalıcı olarak sil" });
    expect(confirm).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText(/kullanıcı adını yazın/), "ays");
    expect(confirm).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText(/kullanıcı adını yazın/), "e");
    expect(confirm).toBeEnabled();

    on((u, i) => i.method === "DELETE" && u.pathname.endsWith("/admin/users/7"), json({ deleted: true, id: 7 }));
    await userEvent.click(confirm);
    await waitFor(() => expect(screen.queryByTestId("admin-user-ayse")).not.toBeInTheDocument());
    expect(screen.getByTestId("admin-users-notice")).toHaveTextContent("ayse: hesap silindi.");
    expect(screen.queryByTestId("admin-user-panel")).not.toBeInTheDocument();
  });

  it("kendi hesabını ve diğer admin hesaplarını kilitler; Yönetici rolünü yalnızca Sistem Yöneticisine sunar", async () => {
    on(isUsers, json({ users: [
      user({ id: 5, username: "boss1", email: "boss1@example.com", role: "admin" }),
      user({ id: 6, username: "boss2", email: "boss2@example.com", role: "admin" }),
      user({ id: 7, username: "plain1" }),
    ] }), false);
    on(isAudit, auditPage([]), false);
    const { unmount } = renderPage(STORED_ADMIN, "/admin/users?tab=users&user=5");
    let panel = await screen.findByTestId("admin-user-panel");
    expect(within(panel).getByText("Kendi hesabınızı buradan değiştiremezsiniz.")).toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Hesabı pasifleştir" })).not.toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Hesabı sil" })).not.toBeInTheDocument();
    unmount();

    const second = renderPage(STORED_ADMIN, "/admin/users?tab=users&user=6");
    panel = await screen.findByTestId("admin-user-panel");
    expect(within(panel).getByText("Yönetici hesaplarını yalnızca Sistem Yöneticisi değiştirebilir.")).toBeInTheDocument();
    expect(within(panel).queryByRole("radio")).not.toBeInTheDocument();
    second.unmount();

    const third = renderPage(STORED_ADMIN, "/admin/users?tab=users&user=7");
    panel = await screen.findByTestId("admin-user-panel");
    expect(within(panel).getAllByRole("radio").map((r) => r.getAttribute("value"))).toEqual(["user", "analyst"]);
    third.unmount();

    renderPage(BOOTSTRAP, "/admin/users?tab=users&user=7");
    panel = await screen.findByTestId("admin-user-panel");
    expect(within(panel).queryByRole("radio")).not.toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "Yönetici yap" })).toBeEnabled();
  });

  it("telefonda kart listesi ve tam ekran panel gösterir", async () => {
    setViewport(false);
    on(isUsers, json({ users: [user({ id: 3, username: "plain1", mfa_enabled: true })] }));
    on(isAudit, auditPage([]), false);
    renderPage(STORED_ADMIN, "/admin/users?tab=users");
    const card = await screen.findByTestId("admin-user-plain1");
    expect(card.tagName).toBe("LI");
    expect(screen.queryByRole("table")).not.toBeInTheDocument();

    await userEvent.click(within(card).getByRole("button", { name: "plain1 ayrıntılarını aç" }));
    const dialog = await screen.findByRole("dialog", { name: "plain1" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    await userEvent.click(within(dialog).getByRole("button", { name: "Paneli kapat" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(within(screen.getByTestId("admin-user-plain1")).getByRole("button", { name: "plain1 ayrıntılarını aç" })).toHaveFocus();
  });
});

describe("denetim kaydı", () => {
  const USERS = [user({ id: 3, username: "plain1" }), user({ id: 4, username: "other1" })];

  it("Türkiye saatiyle gece yarısı sonrası kaydı doğru güne koyar; güvenlik olayını metinle işaretler; silinmiş hesabı adlandırır", async () => {
    process.env.TZ = "Europe/Istanbul";
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-26T09:00:00Z")); // İstanbul 12:00
    try {
      on(isUsers, json({ users: USERS }));
      on(isAudit, auditPage([
        entry({ id: 3, at: "2026-12-25T21:30:00Z", action: "mfa-throttled", target_id: 3 }), // 26 Ara 00:30
        entry({ id: 2, at: "2026-12-25T20:59:00Z", action: "delete", target_id: 12, target_username: null, target_exists: false }), // 25 Ara 23:59
        entry({ id: 1, at: "2026-12-23T08:00:00Z", action: "role", target_id: 4, target_username: "other1" }),
        entry({ id: 0, at: "2026-12-23T07:00:00Z", action: "mfa-disable", target_id: 4, target_username: "other1" }),
      ], 4));
      renderPage(BOOTSTRAP, "/admin/users?tab=audit");
      const log = await screen.findByTestId("audit-log");
      expect(log).toHaveTextContent("Panelden silinemez; en yenisi üstte.");
      const headings = within(log).getAllByTestId("audit-day").map((h) => h.textContent);
      expect(headings).toEqual(["Bugün", "Dün", "23 Aralık 2026"]);

      const today = within(log).getAllByTestId("audit-entry")[0];
      expect(today).toHaveTextContent("00:30");
      expect(today).toHaveTextContent("MFA deneme sınırı");
      expect(today).toHaveTextContent("Güvenlik olayı");
      expect(within(log).getAllByTestId("audit-entry")[1]).toHaveTextContent("Silinmiş hesap #12");
      expect(within(log).getAllByTestId("audit-entry")[1]).toHaveTextContent("23:59");
      const mfaOff = within(log).getAllByTestId("audit-entry")[3];
      expect(mfaOff).toHaveTextContent("MFA kapatıldı");
      expect(mfaOff).toHaveTextContent("Güvenlik olayı");
      expect(within(log).getAllByTestId("audit-entry")[2]).not.toHaveTextContent("Güvenlik olayı");
    } finally {
      vi.useRealTimers();
    }
  });

  it("ayrıntılar Türkçe gösterilir; tanınmayan ayrıntı olduğu gibi kalır", async () => {
    on(isUsers, json({ users: USERS }));
    on(isAudit, auditPage([
      entry({ id: 4, action: "role-request", detail: "approve: user->analyst" }),
      entry({ id: 3, action: "status", detail: "active->inactive" }),
      entry({ id: 2, action: "delete", detail: "username=ayse role=user", target_username: "ayse", target_exists: false }),
      entry({ id: 1, action: "role", detail: "user->superuser" }),
    ], 4));
    renderPage(BOOTSTRAP, "/admin/users?tab=audit");
    const log = await screen.findByTestId("audit-log");
    const details = (await within(log).findAllByTestId("audit-detail")).map((d) => d.textContent);
    expect(details).toEqual([
      "Onaylandı: Normal Kullanıcı → SOC Ekip Üyesi",
      "Etkin → Pasif",
      "Ad: ayse · Rol: Normal Kullanıcı",
      "user->superuser",
    ]);
    expect(log).not.toHaveTextContent("approve:");
    // Ham metin eş aralıklı, çeviri normal yazı tipinde.
    const [translated, , , raw] = within(log).getAllByTestId("audit-detail");
    expect(translated).not.toHaveClass("font-mono");
    expect(raw).toHaveClass("font-mono");
  });

  it("filtreler sunucuya gider ve adreste tutulur; sayfalama filtrelerle birlikte çalışır; filtre değişince ilk sayfaya döner", async () => {
    on(isUsers, json({ users: USERS }));
    on(isAudit, auditPage([entry({ id: 50 })], 45), false);
    renderPage(BOOTSTRAP, "/admin/users?tab=audit");
    const log = await screen.findByTestId("audit-log");
    await within(log).findByText("1–20 / 45");

    await userEvent.click(within(log).getByRole("button", { name: "Durum ve silme" }));
    await userEvent.selectOptions(within(log).getByLabelText("Hesap"), "3");
    await userEvent.type(within(log).getByLabelText("Başlangıç"), "2026-12-01");
    await userEvent.type(within(log).getByLabelText("Bitiş"), "2026-12-26");
    await waitFor(() => expect(search().get("to")).toBe("2026-12-26"));

    await userEvent.click(within(log).getByRole("button", { name: "Sonraki" }));
    await waitFor(() => expect(search().get("page")).toBe("2"));

    const range = localDayRangeToUtc("2026-12-01", "2026-12-26")!;
    await waitFor(() => {
      const last = calls((u) => isAudit(u)).at(-1)![0];
      expect(last.searchParams.getAll("action")).toEqual(["status", "delete", "account-self-delete"]);
      expect(last.searchParams.get("account_id")).toBe("3");
      expect(last.searchParams.get("since")).toBe(range.since);
      expect(last.searchParams.get("until")).toBe(range.until);
      expect(last.searchParams.get("offset")).toBe("20");
    });
    expect(search().get("group")).toBe("status");
    expect(search().get("account")).toBe("3");
    expect(search().get("from")).toBe("2026-12-01");

    await userEvent.click(within(log).getByRole("button", { name: "MFA" }));
    expect(search().get("page")).toBeNull();
    await waitFor(() => expect(calls((u) => isAudit(u)).at(-1)![0].searchParams.get("offset")).toBe("0"));
  });

  it("adresten filtreleri geri yükler", async () => {
    on(isUsers, json({ users: USERS }));
    on(isAudit, auditPage([entry({ id: 1 })], 30, 20), false);
    renderPage(BOOTSTRAP, "/admin/users?tab=audit&group=security&account=4&page=2");
    const log = await screen.findByTestId("audit-log");
    expect(within(log).getByRole("button", { name: "Güvenlik olayları" })).toHaveAttribute("aria-pressed", "true");
    expect(within(log).getByLabelText("Hesap")).toHaveValue("4");
    await waitFor(() => {
      const url = calls((u) => isAudit(u))[0][0];
      expect(url.searchParams.getAll("action")).toEqual(["mfa-throttled", "provider-key-duplicate", "mfa-disable", "mfa-reset"]);
      expect(url.searchParams.get("account_id")).toBe("4");
      expect(url.searchParams.get("offset")).toBe("20");
    });
  });

  it("ters tarih aralığında istek göndermez ve uyarır", async () => {
    on(isUsers, json({ users: USERS }));
    on(isAudit, auditPage([]), false);
    renderPage(BOOTSTRAP, "/admin/users?tab=audit&from=2026-12-27&to=2026-12-26");
    const log = await screen.findByTestId("audit-log");
    expect(within(log).getByRole("alert")).toHaveTextContent("Başlangıç tarihi bitiş tarihinden sonra olamaz.");
    expect(calls((u) => isAudit(u))).toHaveLength(0);
  });

  it("boş sonuçta boş durum, hatada tekrar deneme gösterir", async () => {
    on(isUsers, json({ users: USERS }));
    on(isAudit, problem("validation-error", 422, "Geçersiz filtre."));
    renderPage(BOOTSTRAP, "/admin/users?tab=audit&group=mfa");
    const log = await screen.findByTestId("audit-log");
    expect(await within(log).findByRole("alert")).toHaveTextContent("Geçersiz filtre.");
    on(isAudit, auditPage([]));
    await userEvent.click(within(log).getByRole("button", { name: /Tekrar dene/ }));
    expect(await within(log).findByText("Bu filtrelere uyan kayıt yok.")).toBeInTheDocument();
  });
});
