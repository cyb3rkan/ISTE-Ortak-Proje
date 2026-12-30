import { createHmac } from "node:crypto";

import { expect, test, type Page } from "./fixtures";

/**
 * Admin panel against the real backend: the mocked suite (e2e/admin-panel)
 * cannot notice when the panel and the real API disagree on fields or filters.
 * Accounts and audit records: `_seed_admin_panel` in tests/integration/e2e_server.py.
 * `ADMIN_SHOTS=<folder>` also saves screenshots there (real-desktop-*, real-mobile-*).
 */
const SHOTS = process.env.ADMIN_SHOTS;
const PASS = "E2E-Integration-Pass-1!";
const STEP_MS = 30_000;

/** The TOTP code (RFC 6238) of the seeded administrator; its key is PASS. */
function totp(stepOffset: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / STEP_MS) + stepOffset));
  const digest = createHmac("sha1", PASS).update(counter).digest();
  const value = digest.readUInt32BE(digest[19] & 0x0f) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, "0");
}

async function submitPassword(page: Page, username: string) {
  await page.goto("/login");
  await page.getByLabel(/Kullanıcı Adı/i).fill(username);
  await page.getByLabel(/Parola/i).fill(PASS);
  await page.getByRole("button", { name: /^Giriş Yap$/ }).click();
}

const signOut = (page: Page) => page.getByRole("button", { name: /Çıkış Yap/ }).first();

/** Open a panel address and return the audit page the real API answered with. */
async function openAudit(page: Page, query: string) {
  const answered = page.waitForResponse(
    (r) => r.url().includes("/api/v1/admin/audit") && r.request().method() === "GET",
  );
  await page.goto(`/admin/audit?${query}`);
  const response = await answered;
  expect(response.status(), query).toBe(200);
  return (await response.json()) as { total: number; entries: { action: string }[] };
}

async function shot(page: Page, name: string) {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/real-${name}.png`, fullPage: true });
}

test.use({ viewport: { width: 1440, height: 900 }, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

test("an administrator without MFA gets no account data", async ({ page }) => {
  await submitPassword(page, "e2e-admin");
  await expect(signOut(page)).toBeVisible();
  const refused = page.waitForResponse((r) => r.url().endsWith("/api/v1/admin/users"));
  await page.goto("/admin/users");
  expect((await refused).status()).toBe(403);
  await expect(page.locator("main").getByText("e2e-pending")).toHaveCount(0);
});

test("the panel works with the real API", async ({ page }, testInfo) => {
  const main = page.locator("main");

  await test.step("sign in: an analyst, then the administrator with MFA", async () => {
    await submitPassword(page, "e2e-analyst");
    await signOut(page).click();
    await expect(page.getByLabel(/Parola/i)).toBeVisible();
    await submitPassword(page, "e2e-panel-admin");
    // A code works once: a retry within the same 30 s uses the next one.
    await page.getByTestId("mfa-code").fill(totp(Math.min(testInfo.retry, 1)));
    await page.getByTestId("mfa-submit").click();
    await expect(signOut(page)).toBeVisible();
  });

  await test.step("users: last completed sign-in and MFA state", async () => {
    await page.goto("/admin/users");
    await expect(main.getByTestId("admin-user-e2e-pending")).toContainText("Kayıt yok");
    await expect(main.getByTestId("admin-user-e2e-pending")).toContainText("MFA kapalı");
    await expect(main.getByTestId("admin-user-e2e-analyst")).not.toContainText("Kayıt yok");
    await expect(main.getByTestId("admin-user-e2e-panel-admin")).toContainText("MFA açık");
  });

  await test.step("audit: deleted accounts are named", async () => {
    await openAudit(page, "group=status");
    await expect(main.getByText(/e2e-deleted #\d+ \(silindi\)/)).toBeVisible();
    await expect(main.getByText("Silinmiş hesap #999")).toBeVisible();
  });

  await test.step("audit: a local day runs from midnight to midnight", async () => {
    const day = await openAudit(page, "from=2026-12-24&to=2026-12-24");
    expect(day.entries.map((e) => e.action)).toEqual(["mfa-throttled"]);
    await expect(main.getByText("00:30")).toBeVisible();
  });

  await test.step("audit: every group is accepted, and filters combine with paging", async () => {
    // Turning MFA off is both an MFA change and a security event.
    for (const group of ["mfa", "security"]) {
      const { entries } = await openAudit(page, `group=${group}`);
      expect(entries.map((e) => e.action), group).toContain("mfa-disable");
      const row = main.getByTestId("audit-entry").filter({ hasText: "MFA kapatıldı" });
      await expect(row).toContainText("Güvenlik olayı");
    }
    const second = await openAudit(page, "group=roles&page=2");
    expect(second.total).toBe(26);
    expect(second.entries).toHaveLength(6);
  });

  await test.step("a SOC request is approved and shows in the account's activity", async () => {
    await page.goto("/");
    await expect(page.getByTestId("admin-recent").getByRole("listitem").first()).toBeVisible();
    await shot(page, "desktop-1-overview");
    const row = page
      .getByTestId("admin-request-queue")
      .getByRole("listitem")
      .filter({ hasText: "e2e-pending" });
    await row.getByRole("button", { name: "Onayla" }).click();
    await row.getByRole("button", { name: "Evet, onayla" }).click();
    await expect(page.getByTestId("admin-users-notice")).toHaveText(
      "e2e-pending: SOC talebi onaylandı.",
    );
    await page.goto("/admin/users");
    await page.getByRole("button", { name: "e2e-pending ayrıntılarını aç" }).click();
    await expect(page.getByTestId("admin-user-activity")).toContainText("SOC talebi karara bağlandı");
    await shot(page, "desktop-2-users-panel");
    await openAudit(page, "");
    await expect(main.getByTestId("audit-entry").first()).toBeVisible();
    await shot(page, "desktop-3-audit");
  });

  await test.step("a manager: account actions and the announcement; system parts are refused", async () => {
    await expect(page.getByTestId("session-role")).toHaveText("Yönetici");
    await page.goto("/admin/users");
    await page.getByRole("button", { name: "e2e-pending ayrıntılarını aç" }).click();
    const panel = page.getByTestId("admin-user-panel");
    await expect(panel.getByRole("button", { name: "Hesabı sil" })).toHaveCount(0);
    await expect(panel.getByTestId("admin-user-usage")).toContainText("Bugünkü yapay zekâ yorumu: 0");
    await panel.getByRole("button", { name: "Oturumları kapat" }).click();
    await panel.getByRole("button", { name: "Evet, oturumları kapat" }).click();
    await expect(panel).toContainText("bütün oturumları kapatıldı");
    // The test server has no mail delivery.
    await panel.getByRole("button", { name: "Parola sıfırlama e-postası gönder" }).click();
    await panel.getByRole("button", { name: "Evet, gönder" }).click();
    await expect(panel.getByRole("alert")).toHaveText("Sunucuda e-posta gönderimi ayarlanmamış; e-posta gönderilmedi.");
    await panel.getByRole("button", { name: "Hesabı pasifleştir" }).click();
    await panel.getByLabel("Sebep (isteğe bağlı)").fill("Deneme sebebi");
    await panel.getByRole("button", { name: "Evet, pasifleştir" }).click();
    await expect(page.getByTestId("admin-user-activity")).toContainText("Etkin → Pasif · Sebep: Deneme sebebi");

    await page.goto("/admin/announcement");
    await page.getByLabel("Duyuru metni").fill("Deneme <b>duyurusu</b>");
    await page.getByRole("button", { name: "Yayınla" }).click();
    await expect(page.getByTestId("announcement-banner")).toContainText("Deneme <b>duyurusu</b>");
    await page.getByRole("button", { name: "Duyuruyu kaldır" }).click();
    await page.getByRole("button", { name: "Evet, kaldır" }).click();
    await expect(page.getByTestId("announcement-banner")).toHaveCount(0);
    // Still in the history until it is deleted for good.
    const entry = page.getByRole("listitem").filter({ hasText: "Deneme <b>duyurusu</b>" });
    await expect(entry).toContainText("Yayından kaldırıldı");
    await entry.getByRole("button", { name: /^Kalıcı sil/ }).click();
    await entry.getByRole("button", { name: "Evet, kalıcı sil" }).click();
    await expect(entry).toHaveCount(0);
    // Left for the unread badge (the last test below reads it as another account).
    await page.getByLabel("Duyuru metni").fill("Okunacak duyuru");
    await page.getByRole("button", { name: "Yayınla" }).click();
    await expect(page.getByTestId("announcement-banner")).toContainText("Okunacak duyuru");

    for (const group of ["access", "system"]) {
      const { entries } = await openAudit(page, `group=${group}`);
      expect(entries.length, group).toBeGreaterThan(0);
    }
    await expect(main.getByText("Duyuru yayınlandı").first()).toBeVisible();
    await expect(main.getByText("Duyuru kalıcı silindi")).toBeVisible();
    await page.goto("/admin/users?tab=system");
    await expect(page.getByTestId("admin-tiles")).toBeVisible();
    await expect(page).toHaveURL(/:\d+\/$/);
    await expect(page.getByRole("link", { name: "Sistem", exact: true })).toHaveCount(0);
    await page.goto("/analyze");
    await expect(page.getByTestId("admin-tiles")).toBeVisible();
  });

  await test.step("phone: no page is wider than the screen", async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    const check = async (name: string) => {
      await shot(page, `mobile-${name}`);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(overflow, name).toBeLessThanOrEqual(0);
    };
    await page.goto("/admin/users");
    await expect(main.getByTestId("admin-user-e2e-pending")).toBeVisible();
    await check("1-users");
    await page.getByRole("button", { name: "e2e-pending ayrıntılarını aç" }).click();
    await expect(page.getByTestId("admin-user-activity")).toContainText("SOC talebi karara bağlandı");
    await check("2-user-panel");
    await openAudit(page, "");
    await expect(main.getByTestId("audit-entry").first()).toBeVisible();
    await check("3-audit");
  });
});

test("another account sees the announcement as unread, then as read", async ({ page }) => {
  await submitPassword(page, "e2e-analyst");
  await expect(signOut(page)).toBeVisible();
  const menu = page.getByRole("navigation", { name: "Primary" });
  await menu.getByRole("link", { name: /^Duyurular\s*, 1 okunmamış duyuru$/ }).click();
  await expect(page.getByRole("listitem").filter({ hasText: "Okunacak duyuru" })).toContainText("Yayında");
  await expect(page.getByTestId("unread-badge")).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("listitem").filter({ hasText: "Okunacak duyuru" })).toBeVisible();
  await expect(page.getByTestId("unread-badge")).toHaveCount(0);
});
