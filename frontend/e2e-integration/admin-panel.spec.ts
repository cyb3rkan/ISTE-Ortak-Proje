import { createHmac } from "node:crypto";

import { expect, test, type Page } from "@playwright/test";

/**
 * Admin panel against the real backend: the mocked suite (e2e/admin-panel)
 * cannot notice when the panel and the real API disagree on fields or filters.
 * Accounts and audit records: `_seed_admin_panel` in tests/integration/e2e_server.py.
 */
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
    (r) => r.url().includes("/admin/audit") && r.request().method() === "GET",
  );
  await page.goto(`/admin/users?tab=audit&${query}`);
  const response = await answered;
  expect(response.status(), query).toBe(200);
  return (await response.json()) as { total: number; entries: { action: string }[] };
}

test.use({ timezoneId: "Europe/Istanbul", locale: "tr-TR" });

test("an administrator without MFA gets no account data", async ({ page }) => {
  await submitPassword(page, "e2e-admin");
  await expect(signOut(page)).toBeVisible();
  const refused = page.waitForResponse((r) => r.url().endsWith("/admin/users"));
  await page.goto("/admin/users?tab=users");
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
    await page.goto("/admin/users?tab=users");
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
    for (const group of ["security", "mfa"]) await openAudit(page, `group=${group}`);
    const second = await openAudit(page, "group=roles&page=2");
    expect(second.total).toBe(26);
    expect(second.entries).toHaveLength(6);
  });

  await test.step("a SOC request is approved and shows in the account's activity", async () => {
    await page.goto("/admin/users");
    const row = page
      .getByTestId("admin-request-queue")
      .getByRole("listitem")
      .filter({ hasText: "e2e-pending" });
    await row.getByRole("button", { name: "Onayla" }).click();
    await row.getByRole("button", { name: "Evet, onayla" }).click();
    await expect(page.getByTestId("admin-users-notice")).toHaveText(
      "e2e-pending: SOC talebi onaylandı.",
    );
    await page.goto("/admin/users?tab=users");
    await page.getByRole("button", { name: "e2e-pending ayrıntılarını aç" }).click();
    await expect(page.getByTestId("admin-user-activity")).toContainText("SOC talebi karara bağlandı");
  });
});
