/**
 * Yönetici panelinin iki seviyesi (sözleşme: "Yönetici seviyeleri").
 * `system` = Sistem Yöneticisi, `manager` = Yönetici; alan yoksa manager.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import { adminLevel, isSystemAdmin, sessionRoleLabel } from "@/auth/adminLevel";
import { describeAdminError } from "@/auth/adminUsersApi";
import type { AuthUser } from "@/auth/authTypes";
import { clearAccessToken, setAccessToken } from "@/auth/tokenStore";
import { ApiError } from "@/lib/api";
import { CachePage } from "@/pages/CachePage";
import {
  EMPTY_AUDIT, MANAGER, SHELL_ROUTES, SYSTEM, SYSTEM_STATUS, account, json, problem, renderApp, renderAs, renderPages, stubApi, where,
  type Reply,
} from "./support/adminHarness";

const NO_USAGE = json({ id: 3, day: "2026-12-30", providers: [], ai_comments_today: 0 });
const NO_LEVEL: AuthUser = { username: "old", role: "admin" };

function api(users = [account()], more: Record<string, Reply> = {}) {
  return stubApi({ ...SHELL_ROUTES, "GET /admin/system": json(SYSTEM_STATUS), "GET /admin/users": json({ users }), "GET /admin/audit": EMPTY_AUDIT, "GET /admin/users/3/usage": NO_USAGE, ...more });
}
async function openPanel(user: AuthUser, id = 3) {
  renderPages(user, `/admin/users?tab=users&user=${id}`);
  return screen.findByTestId("admin-user-panel");
}
const click = (scope: HTMLElement, name: string | RegExp) => userEvent.click(within(scope).getByRole("button", { name }));

beforeEach(() => setAccessToken("test-token"));
afterEach(() => {
  clearAccessToken();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("seviye", () => {
  it.each([
    [SYSTEM, "system", "Sistem Yöneticisi"],
    [MANAGER, "manager", "Yönetici"],
    [NO_LEVEL, "manager", "Yönetici"],
    [{ ...SYSTEM, admin_level: "root" }, "manager", "Yönetici"],
    [{ username: "u", role: "user", admin_level: "system" }, null, "Normal Kullanıcı"],
  ])("%o → %s", (user, level, label) => {
    expect(adminLevel(user)).toBe(level);
    expect(isSystemAdmin(user)).toBe(level === "system");
    expect(sessionRoleLabel(user)).toBe(label);
  });

  it.each([[SYSTEM, "Sistem Yöneticisi"], [MANAGER, "Yönetici"], [NO_LEVEL, "Yönetici"]])(
    "%o: üst çubuk ve panel başlığı aynı etiketi gösterir",
    async (user, label) => {
      api();
      renderApp(user);
      expect(await screen.findByTestId("admin-level")).toHaveTextContent(new RegExp(`^${label}$`));
      expect(screen.getByTestId("session-role")).toHaveTextContent(new RegExp(`^${label}$`));
      expect(screen.getByTestId("session-role-mobile")).toHaveTextContent(new RegExp(`^${label}$`));
    },
  );
});

describe("yalnızca Sistem Yöneticisi", () => {
  it.each([MANAGER, NO_LEVEL])("%o: Sistem, silme, Yönetici rolü ve CSV hiç görünmez", async (user) => {
    const { calls } = api();
    const panel = await openPanel(user);
    expect(within(panel).queryByText("Hesabı sil")).not.toBeInTheDocument();
    expect(within(panel).queryByRole("radio", { name: "Yönetici" })).not.toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: "Yönetici yap" })).not.toBeInTheDocument();
    await click(panel, /Tümünü denetim kaydında gör/);
    await screen.findByTestId("audit-log");
    expect(screen.queryByRole("button", { name: "CSV indir" })).not.toBeInTheDocument();
    expect(calls("GET /admin/system")).toHaveLength(0);
  });

  it("Sistem Yöneticisi silmeyi, Yönetici yapmayı ve CSV'yi görür", async () => {
    api();
    const panel = await openPanel(SYSTEM);
    expect(within(panel).getByRole("button", { name: "Hesabı sil" })).toBeEnabled();
    expect(within(panel).getByRole("button", { name: "Yönetici yap" })).toBeEnabled();
    await click(panel, /Tümünü denetim kaydında gör/);
    expect(await screen.findByRole("button", { name: "CSV indir" })).toBeInTheDocument();
  });

  it("Yönetici ?tab=system açarsa Genel bakış'a döner, istek atılmaz", async () => {
    const { calls } = api();
    renderPages(MANAGER, "/admin/users?tab=system");
    expect(await screen.findByTestId("admin-tiles")).toBeInTheDocument();
    await waitFor(() => expect(where.current).toBe("/"));
    expect(calls("GET /admin/system")).toHaveLength(0);
  });

  it("Yönetici başka bir yönetici hesabında yalnızca kilit açıklamasını görür", async () => {
    api([account({ id: 6, username: "boss2", role: "admin", mfa_enabled: true })]);
    const panel = await openPanel(MANAGER, 6);
    expect(within(panel).getByText("Yönetici hesaplarını yalnızca Sistem Yöneticisi değiştirebilir.")).toBeInTheDocument();
    expect(within(panel).queryByRole("radio")).not.toBeInTheDocument();
    for (const name of ["Oturumları kapat", "Parola sıfırlama e-postası gönder", "MFA'yı sıfırla", "Hesabı pasifleştir"]) {
      expect(within(panel).queryByRole("button", { name })).not.toBeInTheDocument();
    }
  });

  it.each([[SYSTEM, true], [MANAGER, false], [NO_LEVEL, false]])("%o: önbellek sayfasında temizleme bölümü: %s", async (user, shown) => {
    stubApi({ "GET /cache": json({ entries: 3, size_bytes: 10, ttl_hours: 24 }) });
    renderAs(user, <CachePage />, "/cache");
    await screen.findByTestId("cache-tiles");
    expect(screen.queryAllByRole("button", { name: "Cache'i temizle" })).toHaveLength(shown ? 1 : 0);
  });
});

// Her seviye kendi yönettiği hesapta: Sistem Yöneticisi admin, Yönetici user/analyst.
describe.each([["Sistem Yöneticisi", SYSTEM, "admin"], ["Yönetici", MANAGER, "user"]])("hesap işlemleri — %s", (_l, user, role) => {
  it("oturumları onayla kapatır", async () => {
    const { calls } = api([account({ role })], { "POST /admin/users/3/sessions/revoke": json({ revoked: true, id: 3 }) });
    const panel = await openPanel(user);
    await click(panel, "Oturumları kapat");
    expect(calls("POST /admin/users/3/sessions/revoke")).toHaveLength(0);
    await click(panel, "Evet, oturumları kapat");
    expect(await within(panel).findByRole("status")).toHaveTextContent("plain1 hesabının bütün oturumları kapatıldı; yeniden giriş yapabilir.");
    expect(calls("POST /admin/users/3/sessions/revoke")).toHaveLength(1);
  });

  it("parola e-postasında teslim edildi demez", async () => {
    api([account({ role })], { "POST /admin/users/3/password-reset": json({ status: "accepted", id: 3 }, 202) });
    const panel = await openPanel(user);
    await click(panel, "Parola sıfırlama e-postası gönder");
    await click(panel, "Evet, gönder");
    expect(await within(panel).findByRole("status")).toHaveTextContent(/gönderimi başlatıldı/);
  });

  it.each([["configured", false], ["not_configured", true]])("MFA sıfırlama, e-posta %s", async (delivery, warned) => {
    api([account({ role, mfa_enabled: true })], {
      "POST /admin/users/3/mfa/reset": json({ mfa_reset: true, id: 3, email_delivery: delivery }),
    });
    const panel = await openPanel(user);
    await click(panel, "MFA'yı sıfırla");
    await click(panel, "Evet, sıfırla");
    expect(await within(panel).findByRole("status")).toHaveTextContent(/iki aşamalı doğrulaması sıfırlandı/);
    expect(within(panel).queryAllByText("Hesap sahibine e-posta gönderilemedi, kendiniz haber verin.")).toHaveLength(warned ? 1 : 0);
    expect(within(screen.getByTestId("admin-user-plain1")).getByText("MFA kapalı")).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "MFA'yı sıfırla" })).toBeDisabled();
  });
});

describe("hesap işlemleri — kurallar", () => {
  it.each([
    [{ mfa_enabled: false }, "MFA'yı sıfırla", "Bu hesapta MFA kapalı."],
    [{ is_active: false }, "Parola sıfırlama e-postası gönder", "Hesap pasif; önce etkinleştirin."],
    [{ email_verified: false }, "Parola sıfırlama e-postası gönder", "E-posta adresi doğrulanmamış."],
  ])("%o: %s kullanılamaz ve nedeni yazar", async (over, name, reason) => {
    api([account(over)]);
    const button = within(await openPanel(MANAGER)).getByRole("button", { name });
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription(reason);
  });

  it("klavye: onay açılınca odak Vazgeç'te, Esc yalnızca onayı kapatır ve odağı geri verir", async () => {
    api();
    const panel = await openPanel(MANAGER);
    within(panel).getByRole("button", { name: "Oturumları kapat" }).focus();
    await userEvent.keyboard("{Enter}");
    expect(within(panel).getByRole("button", { name: "Vazgeç" })).toHaveFocus();
    await userEvent.keyboard("{Escape}");
    expect(screen.getByTestId("admin-user-panel")).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "Oturumları kapat" })).toHaveFocus();
  });

  it("pasifleştirme sebebi: 120 karakter, kişisel bilgi notu, kırpılıp gönderilir", async () => {
    const { calls } = api([account()], { "POST /admin/users/3/status": json(account({ is_active: false })) });
    const panel = await openPanel(MANAGER);
    await click(panel, "Hesabı pasifleştir");
    const input = within(panel).getByLabelText(/Sebep \(isteğe bağlı\)/);
    expect(input).toHaveAttribute("maxlength", "120");
    expect(input).toHaveAccessibleDescription(/Kişisel bilgi yazmayın/);
    await userEvent.type(input, "  Uzun süredir kullanılmıyor ");
    await click(panel, "Evet, pasifleştir");
    await waitFor(() => expect(calls("POST /admin/users/3/status")).toHaveLength(1));
    expect(JSON.parse(String(calls("POST /admin/users/3/status")[0].init.body))).toEqual({
      is_active: false, reason: "Uzun süredir kullanılmıyor",
    });
  });
});

describe("hata mesajları", () => {
  const err = (code: string, status: number, extra: object = {}) =>
    new ApiError("raw", status, { type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail: "", ...extra });
  it.each([
    ["system-admin-required", 403, "Bu işlemi yalnızca Sistem Yöneticisi yapabilir."],
    ["admin-protected", 403, "Yönetici hesaplarını yalnızca Sistem Yöneticisi değiştirebilir."],
    ["password-reset-not-allowed", 409, "Parola sıfırlama e-postası gönderilmedi: hesap pasif ya da e-posta adresi doğrulanmamış."],
    ["registration-locked", 409, "Yeni kayıtlar sunucu ayarlarında kapalı; panelden açılamaz."],
    ["email-not-configured", 503, "Sunucuda e-posta gönderimi ayarlanmamış; e-posta gönderilmedi."],
    ["mfa-required", 403, "Bu işlem için iki aşamalı doğrulamayla giriş yapın."],
  ])("%s", (code, status, text) => expect(describeAdminError(err(code, status))).toBe(text));

  it("429 bekleme süresini söyler", () => {
    expect(describeAdminError(err("rate-limit", 429, { retry_after_seconds: 40 }))).toBe(
      "Çok fazla istek gönderildi. 40 saniye sonra tekrar deneyin.");
  });

  it("parola e-postasında 429, hesabın kod sınırını da anlatır", async () => {
    api([account()], { "POST /admin/users/3/password-reset": problem("rate-limit", 429, "x", { retry_after_seconds: 60 }) });
    const panel = await openPanel(MANAGER);
    await click(panel, "Parola sıfırlama e-postası gönder");
    await click(panel, "Evet, gönder");
    const alert = await within(panel).findByRole("alert");
    expect(alert).toHaveTextContent(/kısa süre önce kod gönderilmiş ya da günlük kod hakkı dolmuş/);
    expect(alert).toHaveTextContent("60 saniye");
  });

  it("panel mfa-required alırsa kurulum uyarısını gösterir", async () => {
    stubApi({ "GET /admin/users": problem("mfa-required", 403) });
    renderPages(MANAGER, "/");
    expect(await screen.findByTestId("admin-mfa-required")).toBeInTheDocument();
  });
});

describe("Sistem sayfası", () => {
  const open = (more: Record<string, Reply>) => {
    const a = api([account()], more);
    renderPages(SYSTEM, "/admin/users?tab=system");
    return a;
  };

  it("özeti gösterir", async () => {
    open({ "GET /admin/system": json(SYSTEM_STATUS) });
    const tab = await screen.findByTestId("system-summary");
    expect(tab).toHaveTextContent("2.0.0");
    expect(tab).toHaveTextContent("1 gün 2 saat");
    expect(tab).toHaveTextContent("108.0 KB");
    expect(tab).toHaveTextContent("Ayarlanmamış");
    expect(tab).toHaveTextContent("VirusTotal");
  });

  it("kaydı onayla kapatır, sonra açma düğmesi görünür", async () => {
    const { calls } = open({
      "GET /admin/system": json(SYSTEM_STATUS),
      "PUT /admin/settings/registration": json({ enabled: false, locked_by_server: false }),
    });
    const card = await screen.findByTestId("system-registration");
    await click(card, "Yeni kayıtları kapat");
    expect(calls("PUT /admin/settings/registration")).toHaveLength(0);
    await click(card, "Evet, kapat");
    expect(await within(card).findByRole("status")).toHaveTextContent("Yeni kayıtlar kapatıldı.");
    expect(JSON.parse(String(calls("PUT /admin/settings/registration")[0].init.body))).toEqual({ enabled: false });
    expect(within(card).getByRole("button", { name: "Yeni kayıtları aç" })).toBeEnabled();
  });

  it("sunucuda kapalıysa düğme kilitli ve açıklamalıdır", async () => {
    open({ "GET /admin/system": json({ ...SYSTEM_STATUS, registration: { enabled: false, locked_by_server: true } }) });
    const card = await screen.findByTestId("system-registration");
    const button = within(card).getByRole("button", { name: "Yeni kayıtları aç" });
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription(/sunucu ayarlarında kapalı/);
  });

  it("önbellek temizlenince sonuç ekranda kalır", async () => {
    const { calls } = open({
      "GET /admin/system": json(SYSTEM_STATUS),
      "DELETE /cache": json({ cleared: true, removed_entries: 12, message: "ok" }),
    });
    await userEvent.type(await screen.findByLabelText(/Onay için TEMİZLE yaz/), "TEMİZLE");
    await userEvent.click(screen.getByRole("button", { name: "Cache'i temizle" }));
    await waitFor(() => expect(calls("GET /admin/system")).toHaveLength(2));
    expect(screen.getByText(/12 kayıt silindi/)).toBeInTheDocument();
  });

  it("403 ve mfa-required anlaşılır gösterilir", async () => {
    open({ "GET /admin/system": problem("system-admin-required", 403) });
    expect(await screen.findByRole("alert")).toHaveTextContent("yalnızca Sistem Yöneticisi yapabilir");
  });

  it("bu sayfada mfa-required kurulum bağlantısı verir", async () => {
    open({ "GET /admin/system": problem("mfa-required", 403) });
    expect(await screen.findByTestId("admin-mfa-required")).toBeInTheDocument();
  });
});

describe("CSV indirme", () => {
  const PATH = "/admin/users?tab=audit&group=mfa&account=3&from=2026-12-24&to=2026-12-25&page=2";
  const csv = (truncated: string) =>
    new Response("\uFEFFid,at\n1,x\n", {
      headers: { "content-type": "text/csv; charset=utf-8", "X-Audit-Export-Truncated": truncated, "X-Audit-Export-Total": "12500" },
    });
  const page = json({ entries: [], total: 30, limit: 20, offset: 20 });

  it.each([["true", true], ["false", false]])("ekrandaki filtreleri uygular; kesildi=%s", async (flag, cut) => {
    let saved = "";
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { saved = this.download; });
    const { calls } = api([account()], { "GET /admin/audit": page, "GET /admin/audit/export": () => csv(flag) });
    renderPages(SYSTEM, PATH);
    await userEvent.click(await screen.findByRole("button", { name: "CSV indir" }));
    const status = await within(screen.getByTestId("audit-log")).findByRole("status");
    if (cut) expect(status).toHaveTextContent(/yalnızca en yeni kayıtlar var.*12\.500/);
    else expect(status).not.toHaveTextContent(/en yeni/);
    expect(saved).toMatch(/^denetim-kaydi-\d{4}-\d{2}-\d{2}\.csv$/);

    const sent = calls("GET /admin/audit/export")[0].url.searchParams;
    const listed = calls("GET /admin/audit")[0].url.searchParams;
    for (const key of ["action", "account_id", "since", "until"]) expect(sent.getAll(key)).toEqual(listed.getAll(key));
    expect(sent.has("limit") || sent.has("offset")).toBe(false);
  });

  it("hata olursa dosya indirmez", async () => {
    const saved = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    api([account()], { "GET /admin/audit": page, "GET /admin/audit/export": problem("system-admin-required", 403) });
    renderPages(SYSTEM, PATH);
    await userEvent.click(await screen.findByRole("button", { name: "CSV indir" }));
    expect(await within(screen.getByTestId("audit-log")).findByRole("alert")).toHaveTextContent("yalnızca Sistem Yöneticisi");
    expect(saved).not.toHaveBeenCalled();
  });
});
