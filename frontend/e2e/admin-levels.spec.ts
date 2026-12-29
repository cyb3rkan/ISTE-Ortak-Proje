import { readFile } from "node:fs/promises";

import { expect, test, type Page, type Route } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * Yönetici panelinin iki seviyesi: Sistem Yöneticisi ve Yönetici. Bütün API
 * taklittir ve durumludur; gerçek backend'e istek gitmez.
 * `ADMIN_SHOTS=<klasör>` ekran görüntülerini oraya yazar.
 */
const SHOTS = process.env.ADMIN_SHOTS;
const NOW = new Date("2026-12-29T09:00:00Z"); // İstanbul 12:00
const MESSAGE = "Bugün 22:00'de <b>bakım</b> var.\nYaklaşık 30 dakika sürecek.";

type Level = "system" | "manager";
const LEVELS: ReadonlyArray<{ level: Level; label: string }> = [
  { level: "system", label: "Sistem Yöneticisi" },
  { level: "manager", label: "Yönetici" },
];

interface Announcement { message: string; level: string; expires_at: string | null; updated_at: string }
interface Mock {
  requests: Array<{ method: string; path: string; query: URLSearchParams; body: unknown }>;
  announcement: Announcement | null;
  /** Error code every /admin request is refused with. */
  refuse: string | null;
  truncated: boolean;
}

function reply(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
}
function refuse(route: Route, code: string, status = 403) {
  return route.fulfill({
    status, contentType: "application/problem+json",
    body: JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail: "ham sunucu metni" }),
  });
}

async function install(page: Page, level: Level): Promise<Mock> {
  const mock: Mock = { requests: [], announcement: null, refuse: null, truncated: true };
  const account = (o: object) => ({
    email: "kisi@ornek.com", role: "user", email_verified: true, is_active: true, requested_role: null,
    created_at: "2026-11-02T10:00:00Z", mfa_enabled: false, last_login_at: "2026-12-28T08:15:00Z", ...o,
  });
  const users = [
    account({ id: 27, username: "mert.e", requested_role: "analyst" }),
    account({ id: 19, username: "zeynep.b", role: "analyst", mfa_enabled: true }),
    account({ id: 8, username: "eski.hesap", is_active: false, last_login_at: null }),
    account({ id: 4, username: "soc.admin", role: "admin", mfa_enabled: true }),
  ] as Array<Record<string, unknown> & { id: number }>;
  const entry = (id: number, at: string, action: string, detail: string | null, target: [number, string] | null) => ({
    id, at, actor: "admin", actor_account_id: null, target_id: target?.[0] ?? null, action, detail,
    target_username: target?.[1] ?? null, target_exists: target !== null,
  });
  const audit = [
    entry(9, "2026-12-29T08:40:00Z", "announcement-set", "level=warning until=-", null),
    entry(8, "2026-12-29T08:10:00Z", "mfa-reset", null, [19, "zeynep.b"]),
    entry(7, "2026-12-28T14:00:00Z", "status", "active->inactive; reason=Uzun süredir kullanılmıyor", [8, "eski.hesap"]),
    entry(6, "2026-12-28T13:00:00Z", "sessions-revoke", null, [8, "eski.hesap"]),
    entry(5, "2026-12-28T12:00:00Z", "registration", "closed->open", null),
    entry(4, "2026-12-27T09:00:00Z", "audit-export", "rows=10000 total=12500", null),
  ];
  let registration = true;

  await page.clock.setFixedTime(NOW);
  await installApiMock(page, { authed: true, bootstrap: level === "system" });
  const handle = async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname.replace(/^.*\/api\/v1/, "");
    const method = request.method();
    mock.requests.push({ method, path, query: url.searchParams, body: request.postData() ? request.postDataJSON() : null });
    if (path === "/announcement") return reply(route, { announcement: mock.announcement });
    if (mock.refuse) return refuse(route, mock.refuse);
    const systemOnly =
      path === "/admin/system" || path === "/admin/settings/registration" || path === "/admin/audit/export" || method === "DELETE" && path !== "/admin/announcement";
    if (systemOnly && level !== "system") return refuse(route, "system-admin-required");

    if (path === "/admin/users") return reply(route, { users });
    if (path === "/admin/audit") {
      const actions = url.searchParams.getAll("action");
      const target = url.searchParams.get("account_id");
      const rows = audit.filter((e) => (!actions.length || actions.includes(e.action)) && (!target || e.target_id === Number(target)));
      return reply(route, { entries: rows, total: rows.length, limit: 20, offset: 0 });
    }
    if (path === "/admin/audit/export") {
      return route.fulfill({
        status: 200, contentType: "text/csv; charset=utf-8", body: "\uFEFFid,at\r\n9,2026\r\n",
        headers: { "X-Audit-Export-Truncated": String(mock.truncated), "X-Audit-Export-Total": "12500" },
      });
    }
    if (path === "/admin/system") {
      return reply(route, {
        version: "2.0.0", uptime_seconds: 93_900, schema_version: 11, database_size_bytes: 110_592,
        providers: ["VirusTotal", "AbuseIPDB", "Shodan", "AlienVault OTX", "CrowdSec", "ZeroBounce"].map((name, i) => ({ name, configured: i < 4 })),
        ai_enabled: true, email_delivery: "not_configured", admin_mfa_required: true,
        registration: { enabled: registration, locked_by_server: false },
        cache: { entries: 1284, hits: null, misses: null, size_bytes: 19_503_513, ttl_hours: 24 },
        accounts_by_role: { user: 2, analyst: 1, admin: 1 },
      });
    }
    if (path === "/admin/settings/registration") {
      registration = (request.postDataJSON() as { enabled: boolean }).enabled;
      return reply(route, { enabled: registration, locked_by_server: false });
    }
    if (path === "/admin/announcement") {
      if (method === "DELETE") {
        mock.announcement = null;
        return reply(route, { cleared: true });
      }
      mock.announcement = { ...(request.postDataJSON() as Omit<Announcement, "updated_at">), updated_at: "2026-12-29T09:00:00Z" };
      return reply(route, { announcement: mock.announcement });
    }
    const m = /^\/admin\/users\/(\d+)\/(.+)$/.exec(path);
    const user = m ? users.find((u) => u.id === Number(m[1])) : undefined;
    if (m && user) {
      if (m[2] === "sessions/revoke") return reply(route, { revoked: true, id: user.id });
      if (m[2] === "password-reset") return reply(route, { status: "accepted", id: user.id }, 202);
      if (m[2] === "mfa/reset") {
        user.mfa_enabled = false;
        return reply(route, { mfa_reset: true, id: user.id, email_delivery: "not_configured" });
      }
      if (m[2] === "status") {
        user.is_active = (request.postDataJSON() as { is_active: boolean }).is_active;
        return reply(route, user);
      }
    }
    return reply(route, { detail: "Not mocked." }, 404);
  };
  await page.route("**/api/v1/admin/**", handle);
  await page.route("**/api/v1/announcement", handle);
  return mock;
}

async function shot(page: Page, name: string) {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });
}
async function noOverflow(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
}
const panelOf = (page: Page) => page.getByTestId("admin-user-panel");

for (const { level, label } of LEVELS) {
  test.describe(`${label} — masaüstü`, () => {
    test.use({ viewport: { width: 1440, height: 900 }, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

    test("etiketler aynı, sekmeler seviyeye göre; klavyeyle gezilir", async ({ page }) => {
      await install(page, level);
      await page.goto("/admin/users");
      await expect(page.getByTestId("admin-level")).toHaveText(label);
      await expect(page.getByTestId("session-role")).toHaveText(label);
      const names = ["Genel bakış", /Kullanıcılar/, "Denetim kaydı", "Duyuru", ...(level === "system" ? ["Sistem"] : [])];
      await expect(page.getByRole("tab")).toHaveText(names);
      await expect(page.getByTestId("admin-recent").getByRole("listitem").first()).toBeVisible();
      await shot(page, `${level}-1-genel-bakis`);

      // Left from the first tab wraps to the last one of this level.
      await page.getByRole("tab", { name: "Genel bakış" }).focus();
      await page.keyboard.press("ArrowLeft");
      const last = page.getByRole("tab", { name: level === "system" ? "Sistem" : "Duyuru" });
      await expect(last).toBeFocused();
      await expect(last).toHaveAttribute("aria-selected", "true");
    });

    test("kullanıcı detayı: klavyeyle MFA sıfırlama, sebepli pasifleştirme", async ({ page }) => {
      const mock = await install(page, level);
      await page.goto("/admin/users?tab=users&user=19");
      const panel = panelOf(page);
      await expect(panel.getByRole("button", { name: "Hesabı sil" })).toHaveCount(level === "system" ? 1 : 0);
      await expect(panel.getByRole("radio")).toHaveCount(level === "system" ? 3 : 2);

      const reset = panel.getByRole("button", { name: "MFA'yı sıfırla" });
      await reset.focus();
      await page.keyboard.press("Enter");
      await expect(panel.getByRole("button", { name: "Vazgeç" })).toBeFocused();
      await page.keyboard.press("Escape");
      await expect(panel).toBeVisible();
      await expect(reset).toBeFocused();
      await page.keyboard.press("Enter");
      await page.keyboard.press("Tab");
      await page.keyboard.press("Enter");
      await expect(panel.getByText("Hesap sahibine e-posta gönderilemedi, kendiniz haber verin.")).toBeVisible();
      await expect(panel.getByRole("status").filter({ hasText: "sıfırlandı" })).toBeFocused();
      await expect(reset).toBeDisabled();
      await shot(page, `${level}-2-kullanici-detayi`);

      await panel.getByRole("button", { name: "Hesabı pasifleştir" }).click();
      await panel.getByLabel("Sebep (isteğe bağlı)").fill("x".repeat(130));
      await panel.getByRole("button", { name: "Evet, pasifleştir" }).click();
      await expect(page.getByTestId("admin-users-notice")).toHaveText("zeynep.b: hesap pasifleştirildi.");
      const sent = mock.requests.find((r) => r.path === "/admin/users/19/status")!;
      expect(sent.body).toEqual({ is_active: false, reason: "x".repeat(120) });
      await expect(panel.getByRole("button", { name: "Parola sıfırlama e-postası gönder" })).toBeDisabled();
      await expect(panel.getByText("Hesap pasif; önce etkinleştirin.")).toBeVisible();
    });

    test("duyuru: yayınla, bant, kapat, yeniden yayınla, kaldır", async ({ page }) => {
      const mock = await install(page, level);
      await page.goto("/admin/users?tab=announcement");
      await page.getByLabel("Duyuru metni").fill(MESSAGE);
      await page.getByRole("radio", { name: "Uyarı" }).check();
      await expect(page.getByTestId("announcement-preview")).toContainText("<b>bakım</b>");
      await shot(page, `${level}-3-duyuru-onizleme`);
      await page.getByRole("button", { name: "Yayınla" }).click();
      const banner = page.getByTestId("announcement-banner");
      await expect(banner).toContainText("<b>bakım</b>");
      await expect(banner.locator("b")).toHaveCount(0);
      await shot(page, `${level}-4-ust-bant`);

      await banner.getByRole("button", { name: "Duyuruyu kapat" }).click();
      await expect(banner).toHaveCount(0);
      const stored = await page.evaluate(() => Object.entries(localStorage).filter(([k]) => k.includes("announcement")));
      expect(stored.map(([, v]) => v)).toEqual(["2026-12-29T09:00:00Z"]);
      await page.goto("/cache");
      await expect(page.getByTestId("cache-tiles")).toBeVisible();
      await expect(banner).toHaveCount(0);
      await expect(page.getByRole("button", { name: "Cache'i temizle" })).toHaveCount(level === "system" ? 1 : 0);

      mock.announcement = { ...mock.announcement!, updated_at: "2026-12-29T10:00:00Z" };
      await page.goto("/admin/users?tab=announcement");
      await expect(banner).toBeVisible();
      await page.getByRole("button", { name: "Duyuruyu kaldır" }).click();
      await page.getByRole("button", { name: "Evet, kaldır" }).click();
      await expect(page.getByText("Duyuru kaldırıldı.")).toBeVisible();
      await expect(banner).toHaveCount(0);
    });

    test("denetim kaydı: yeni etiketler ve seviyeye göre CSV", async ({ page }) => {
      const mock = await install(page, level);
      await page.goto("/admin/users?tab=audit");
      const log = page.getByTestId("audit-log");
      await expect(log).toContainText("Etkin → Pasif · Sebep: Uzun süredir kullanılmıyor");
      const button = log.getByRole("button", { name: "CSV indir" });
      if (level === "manager") {
        await expect(button).toHaveCount(0);
        await shot(page, `${level}-5-denetim-kaydi`);
        return;
      }
      await log.getByRole("button", { name: "Sistem ve duyuru" }).click();
      await expect(log.getByTestId("audit-entry")).toHaveCount(3);
      const downloading = page.waitForEvent("download");
      await button.click();
      const download = await downloading;
      expect(download.suggestedFilename()).toBe("denetim-kaydi-2026-12-29.csv");
      expect((await readFile(await download.path())).subarray(0, 5).toString("hex")).toBe("efbbbf6964"); // BOM + "id"
      await expect(log.getByRole("status")).toContainText("Dosyada yalnızca en yeni kayıtlar var");
      expect(mock.requests.find((r) => r.path === "/admin/audit/export")!.query.getAll("action")).toContain("cache-clear");
      await shot(page, `${level}-5-denetim-kaydi`);
    });

    test("mfa-required: panel verisi yerine kurulum bağlantısı", async ({ page }) => {
      const mock = await install(page, level);
      mock.refuse = "mfa-required";
      await page.goto("/admin/users");
      await expect(page.getByTestId("admin-mfa-required")).toBeVisible();
      await expect(page.getByRole("tab")).toHaveCount(0);
    });
  });

  test.describe(`${label} — telefon (390 px)`, () => {
    test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

    test("sekmeler, detay ve bant taşmaz", async ({ page }) => {
      const mock = await install(page, level);
      mock.announcement = { message: `${MESSAGE} ${"uzunkelime".repeat(12)}`, level: "warning", expires_at: null, updated_at: "2026-12-29T08:00:00Z" };
      const tabs: Array<[string, string]> = [["", "genel-bakis"], ["tab=announcement", "duyuru"], ["tab=audit", "denetim-kaydi"]];
      if (level === "system") tabs.push(["tab=system", "sistem"]);
      for (const [query, name] of tabs) {
        await page.goto(`/admin/users?${query}`);
        await expect(page.getByTestId("announcement-banner")).toBeVisible();
        await expect(page.getByTestId("session-role-mobile")).toHaveText(label);
        await expect(page.getByRole("tabpanel")).toBeVisible();
        await expect(page.getByRole("tab", { selected: true })).toBeInViewport({ ratio: 0.95 });
        await expect(page.getByText(/yükleniyor…/)).toHaveCount(0);
        await noOverflow(page);
        await shot(page, `${level}-telefon-${name}`);
      }
      await page.goto("/admin/users?tab=users&user=19");
      const sheet = page.getByRole("dialog", { name: "zeynep.b" });
      await sheet.getByRole("button", { name: "Oturumları kapat" }).click();
      await sheet.getByRole("button", { name: "Evet, oturumları kapat" }).click();
      await expect(sheet.getByText("zeynep.b hesabının bütün oturumları kapatıldı; yeniden giriş yapabilir.")).toBeVisible();
      await noOverflow(page);
      await shot(page, `${level}-telefon-kullanici-detayi`);
      if (SHOTS) {
        // The sheet scrolls inside itself; a full-page picture shows only its top.
        await sheet.getByRole("button", { name: "MFA'yı sıfırla" }).scrollIntoViewIfNeeded();
        await shot(page, `${level}-telefon-kullanici-islemleri`);
      }
    });
  });
}

test.describe("yalnızca bir seviye", () => {
  test.use({ viewport: { width: 1440, height: 900 }, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

  test("Sistem Yöneticisi: özet, kaydı kapatıp açma", async ({ page }) => {
    await install(page, "system");
    await page.goto("/admin/users?tab=system");
    await expect(page.getByTestId("system-summary")).toContainText("1 gün 2 saat");
    const card = page.getByTestId("system-registration");
    await shot(page, "system-6-sistem");
    await card.getByRole("button", { name: "Yeni kayıtları kapat" }).click();
    await card.getByRole("button", { name: "Evet, kapat" }).click();
    await expect(card.getByRole("status")).toHaveText("Yeni kayıtlar kapatıldı.");
    await expect(card.getByRole("button", { name: "Yeni kayıtları aç" })).toBeEnabled();
  });

  test("Yönetici ?tab=system: Genel bakış, sistem isteği yok", async ({ page }) => {
    const mock = await install(page, "manager");
    await page.goto("/admin/users?tab=system");
    await expect(page.getByTestId("admin-tiles")).toBeVisible();
    await expect(page).toHaveURL(/\/admin\/users$/);
    expect(mock.requests.some((r) => r.path === "/admin/system")).toBe(false);
  });

  test("sunucu seviyeyi reddederse (403) neden yazar", async ({ page }) => {
    const mock = await install(page, "system");
    await page.goto("/admin/users?tab=audit");
    await expect(page.getByRole("button", { name: "CSV indir" })).toBeEnabled();
    mock.refuse = "system-admin-required";
    await page.getByRole("button", { name: "CSV indir" }).click();
    await expect(page.getByTestId("audit-log").getByRole("alert")).toHaveText("Bu işlemi yalnızca Sistem Yöneticisi yapabilir.");
  });
});
