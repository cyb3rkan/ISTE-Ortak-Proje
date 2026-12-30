import { expect, test, type Locator, type Page, type Route } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * Yönetici paneli (masaüstü + telefon), Türkiye saat diliminde.
 *
 * Admin uç noktaları burada durumlu olarak taklit edilir; denetim kaydı
 * filtreleri (action, account_id, since, until) sunucudaki gibi uygulanır.
 * `ADMIN_SHOTS` ortam değişkeni bir klasör verirse ekran görüntüleri oraya yazılır.
 */

const SHOTS = process.env.ADMIN_SHOTS;
const NOW = new Date("2026-12-26T09:00:00Z"); // İstanbul 12:00

interface User {
  id: number; username: string; email: string; role: string; email_verified: boolean;
  is_active: boolean; requested_role: string | null; created_at: string;
  mfa_enabled: boolean; last_login_at: string | null;
}

function seedUsers(): User[] {
  const u = (o: Partial<User> & Pick<User, "id" | "username">): User => ({
    email: `${o.username.replace(/\W/g, "")}@ornek.com`, role: "user", email_verified: true, is_active: true,
    requested_role: null, created_at: "2026-11-02T10:00:00Z", mfa_enabled: false,
    last_login_at: "2026-12-24T08:15:00Z", ...o,
  });
  return [
    u({ id: 1, username: "admin", email: "admin@example.com", role: "admin", mfa_enabled: true, last_login_at: "2026-12-26T08:50:00Z" }),
    u({ id: 27, username: "mert.e", requested_role: "analyst", created_at: "2026-12-12T09:00:00Z" }),
    u({ id: 31, username: "ayse.k", requested_role: "analyst", email_verified: false, last_login_at: null }),
    u({ id: 19, username: "zeynep.b", role: "analyst", mfa_enabled: true }),
    u({ id: 8, username: "eski.hesap", is_active: false, last_login_at: null }),
    u({ id: 4, username: "soc.admin", role: "admin", mfa_enabled: true }),
  ];
}

interface Entry {
  id: number; at: string; actor: string; actor_account_id: number | null; target_id: number | null;
  action: string; detail: string | null; target_username: string | null; target_exists: boolean;
}

const AUDIT: Entry[] = [
  { id: 9, at: "2026-12-25T21:30:00Z", actor: "ayse.k", actor_account_id: 31, target_id: 31, action: "mfa-throttled", detail: null, target_username: "ayse.k", target_exists: true },
  { id: 8, at: "2026-12-25T20:59:00Z", actor: "admin", actor_account_id: 1, target_id: 12, action: "delete", detail: null, target_username: null, target_exists: false },
  { id: 10, at: "2026-12-25T11:40:00Z", actor: "guvenlik.yoneticisi", actor_account_id: 2, target_id: 19, action: "role-request", detail: "approve: user->analyst", target_username: "zeynep.b", target_exists: true },
  { id: 7, at: "2026-12-25T11:10:00Z", actor: "admin", actor_account_id: 1, target_id: 19, action: "role", detail: "user->analyst", target_username: "zeynep.b", target_exists: true },
  { id: 6, at: "2026-12-25T09:20:00Z", actor: "zeynep.b", actor_account_id: 19, target_id: 19, action: "mfa-enable", detail: null, target_username: "zeynep.b", target_exists: true },
  { id: 5, at: "2026-12-24T15:33:00Z", actor: "admin", actor_account_id: 1, target_id: 8, action: "status", detail: "active->inactive", target_username: "eski.hesap", target_exists: true },
  { id: 4, at: "2026-12-24T06:05:00Z", actor: "mert.e", actor_account_id: 27, target_id: 27, action: "role-request-submitted", detail: "user->analyst", target_username: "mert.e", target_exists: true },
  { id: 3, at: "2026-12-23T13:01:00Z", actor: "deniz.o", actor_account_id: 12, target_id: null, action: "provider-key-duplicate", detail: "virustotal", target_username: null, target_exists: false },
];

function reply(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
}

async function installAdminMock(page: Page, auditRequests: URL[] = []) {
  const users = seedUsers();
  await page.route("**/api/v1/admin/**", async (route) => {
    const url = new URL(route.request().url());
    const method = route.request().method();
    if (url.pathname.endsWith("/admin/users") && method === "GET") return reply(route, { users });
    const m = /\/admin\/users\/(\d+)\/role-request$/.exec(url.pathname);
    if (m && method === "POST") {
      const u = users.find((x) => x.id === Number(m[1]))!;
      const { decision } = route.request().postDataJSON() as { decision: string };
      if (decision === "approve") u.role = u.requested_role ?? u.role;
      u.requested_role = null;
      return reply(route, u);
    }
    if (url.pathname.endsWith("/admin/audit")) {
      auditRequests.push(url);
      const actions = url.searchParams.getAll("action");
      const account = url.searchParams.get("account_id");
      const since = url.searchParams.get("since");
      const until = url.searchParams.get("until");
      if (since && until && Date.parse(since) >= Date.parse(until)) {
        return reply(route, { detail: "Geçersiz aralık." }, 422);
      }
      const rows = AUDIT.filter((e) =>
        (!actions.length || actions.includes(e.action)) &&
        (!account || e.target_id === Number(account) || e.actor_account_id === Number(account)) &&
        (!since || Date.parse(e.at) >= Date.parse(since)) &&
        (!until || Date.parse(e.at) < Date.parse(until)));
      const limit = Number(url.searchParams.get("limit") ?? 20);
      const offset = Number(url.searchParams.get("offset") ?? 0);
      return reply(route, { entries: rows.slice(offset, offset + limit), total: rows.length, limit, offset });
    }
    return reply(route, { detail: "Not mocked." }, 404);
  });
}

/** Hiçbir kelime iki satıra bölünmez: her kelimenin tüm parçaları aynı satırdadır. */
async function expectNoSplitWords(scope: Locator) {
  const width = scope.page().viewportSize()?.width;
  const split = await scope.evaluate((root) => {
    const broken: string[] = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.textContent ?? "";
      for (const m of text.matchAll(/\S+/g)) {
        const range = document.createRange();
        range.setStart(node, m.index);
        range.setEnd(node, m.index + m[0].length);
        const tops = new Set([...range.getClientRects()].map((r) => Math.round(r.top)));
        if (tops.size > 1) broken.push(m[0]);
      }
    }
    return broken;
  });
  expect(split, `genişlik ${width}px`).toEqual([]);
}

async function shot(page: Page, name: string) {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });
}

test.describe("yönetici paneli — masaüstü", () => {
  test.use({ viewport: { width: 1440, height: 900 }, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

  test.beforeEach(async ({ page }) => {
    await page.clock.setFixedTime(NOW);
    await installApiMock(page, { authed: true, role: "admin" });
  });

  test("genel bakış: sayaçlar, onaylı SOC talebi kararı", async ({ page }) => {
    await installAdminMock(page);
    await page.goto("/");
    const queue = page.getByTestId("admin-request-queue");
    await expect(queue.getByText("mert.e")).toBeVisible();
    await expect(page.getByTestId("admin-recent").getByText("MFA deneme sınırı")).toBeVisible();
    await shot(page, "desktop-1-overview");

    const row = queue.getByRole("listitem").filter({ hasText: "mert.e" });
    await row.getByRole("button", { name: "Onayla" }).click();
    await expect(row).toContainText("mert.e SOC Ekip Üyesi olsun mu?");
    await row.getByRole("button", { name: "Evet, onayla" }).click();
    await expect(page.getByTestId("admin-users-notice")).toHaveText("mert.e: SOC talebi onaylandı.");
    await expect(queue.getByText("mert.e")).toHaveCount(0);
  });

  test("kullanıcılar: tablo, panel, Esc ve odak dönüşü, adres", async ({ page }) => {
    await installAdminMock(page);
    await page.goto("/admin/users?tab=users");
    const table = page.getByRole("table", { name: "Hesaplar" });
    await expect(table.getByTestId("admin-user-ayse.k")).toContainText("Kayıt yok");
    await expect(table.getByTestId("admin-user-zeynep.b")).toContainText("MFA açık");

    const opener = page.getByRole("button", { name: "zeynep.b ayrıntılarını aç" });
    await opener.focus();
    await page.keyboard.press("Enter");
    const panel = page.getByTestId("admin-user-panel");
    await expect(panel.getByRole("heading", { name: "zeynep.b" })).toBeFocused();
    await expect(page).toHaveURL(/user=19/);
    await expect(panel.getByTestId("admin-user-activity")).toContainText("Onaylandı: Normal Kullanıcı → SOC Ekip Üyesi");
    await expectNoSplitWords(panel.getByTestId("admin-user-activity"));
    await shot(page, "desktop-2-users-panel");

    await page.keyboard.press("Escape");
    await expect(panel).toHaveCount(0);
    await expect(opener).toBeFocused();
    await expect(page).not.toHaveURL(/user=/);
  });

  test("denetim kaydı: yerel gün grupları, gece yarısı, filtreler sunucuda ve adreste", async ({ page }) => {
    const requests: URL[] = [];
    await installAdminMock(page, requests);
    await page.goto("/admin/users?tab=audit");
    const log = page.getByTestId("audit-log");
    await expect(log.getByTestId("audit-day")).toHaveText(["Bugün", "Dün", "24 Aralık 2026", "23 Aralık 2026"]);
    const first = log.getByTestId("audit-entry").first();
    await expect(first).toContainText("00:30");
    await expect(first).toContainText("Güvenlik olayı");
    await expect(log.getByTestId("audit-entry").nth(1)).toContainText("Silinmiş hesap #12");
    await shot(page, "desktop-3-audit");

    // No waits between the changes: quick successive edits must not drop each other.
    await log.getByRole("button", { name: "Güvenlik olayları" }).click();
    await log.getByLabel("Başlangıç").fill("2026-12-26");
    await log.getByLabel("Bitiş").fill("2026-12-26");
    await expect(page).toHaveURL(/group=security/);
    await expect(page).toHaveURL(/from=2026-12-26&to=2026-12-26/);
    await expect(log.getByTestId("audit-entry")).toHaveCount(1);
    await expect(log.getByTestId("audit-entry")).toContainText("00:30");
    const last = requests.at(-1)!;
    expect(last.searchParams.get("since")).toBe("2026-12-25T21:00:00Z");
    expect(last.searchParams.get("until")).toBe("2026-12-26T21:00:00Z");
    expect(last.searchParams.getAll("action")).toEqual(["mfa-throttled", "provider-key-duplicate", "mfa-disable", "mfa-reset"]);

    await page.reload();
    await expect(log.getByRole("button", { name: "Güvenlik olayları" })).toHaveAttribute("aria-pressed", "true");
    await expect(log.getByLabel("Başlangıç")).toHaveValue("2026-12-26");
    await expect(log.getByTestId("audit-entry")).toHaveCount(1);
  });

  test("Normal Kullanıcı için yönetici isteği gönderilmez", async ({ page }) => {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await installApiMock(page, { authed: true, role: "user" });
    const adminCalls: string[] = [];
    await page.route("**/api/v1/admin/**", (route) => {
      adminCalls.push(route.request().url());
      return reply(route, { detail: "Forbidden" }, 403);
    });
    await page.goto("/admin/users");
    await expect(page.getByText("Bu sayfa yalnızca Yönetici rolüne açıktır.")).toBeVisible();
    expect(adminCalls).toEqual([]);
  });
});

test.describe("yönetici paneli — telefon", () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

  test.beforeEach(async ({ page }) => {
    await page.clock.setFixedTime(NOW);
    await installApiMock(page, { authed: true, role: "admin" });
    await installAdminMock(page);
  });

  async function noHorizontalOverflow(page: Page) {
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  }

  test("genel bakış taşmaz", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByTestId("admin-request-queue").getByText("mert.e")).toBeVisible();
    await noHorizontalOverflow(page);
    await shot(page, "mobile-1-overview");
  });

  test("kullanıcılar kart olarak görünür; panel tam ekran açılır ve kapanır", async ({ page }) => {
    await page.goto("/admin/users?tab=users");
    const card = page.getByTestId("admin-user-zeynep.b");
    await expect(card).toBeVisible();
    await expect(page.getByRole("table")).toHaveCount(0);
    await noHorizontalOverflow(page);
    await shot(page, "mobile-2-users");

    await card.getByRole("button", { name: "zeynep.b ayrıntılarını aç" }).click();
    const dialog = page.getByRole("dialog", { name: "zeynep.b" });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByTestId("admin-user-activity")).toContainText("Onaylandı: Normal Kullanıcı → SOC Ekip Üyesi");
    // Satır sonu her genişlikte başka bir yere düşer; kısa çizgide de bölünmemeli ("analyst- / >user").
    for (let width = 320; width <= 440; width += 4) {
      await page.setViewportSize({ width, height: 844 });
      await expectNoSplitWords(dialog.getByTestId("admin-user-activity"));
    }
    await page.setViewportSize({ width: 390, height: 844 });
    await shot(page, "mobile-3-user-sheet");
    await dialog.getByRole("button", { name: "Paneli kapat" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(card.getByRole("button", { name: "zeynep.b ayrıntılarını aç" })).toBeFocused();
  });

  test("denetim kaydı kart listesi, gece yarısı kaydı doğru günde", async ({ page }) => {
    await page.goto("/admin/users?tab=audit");
    const log = page.getByTestId("audit-log");
    await expect(log.getByTestId("audit-day").first()).toHaveText("Bugün");
    await expect(log.getByTestId("audit-entry").first()).toContainText("00:30");
    await noHorizontalOverflow(page);
    await shot(page, "mobile-4-audit");
  });
});
