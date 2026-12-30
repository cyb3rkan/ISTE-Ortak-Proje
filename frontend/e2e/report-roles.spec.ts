import { readFileSync } from "node:fs";

import { expect, test, type Page } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * Role-based report view: the session role (from /auth/refresh + /auth/me)
 * selects the report. `analyst` and `admin` get the SOC report; any
 * unrecognised role gets the everyday report. Rendered from the backend-mapper
 * fixture (e2e/fixtures/scoring-dtos.json); no provider calls.
 *
 * NOTE: this is a presentation boundary only — the mocked API (like the real
 * backend today) returns the full DTO to every role.
 */
const FIXTURES = JSON.parse(
  readFileSync(new URL("./fixtures/scoring-dtos.json", import.meta.url), "utf-8"),
) as Record<"tor" | "email", { ioc: string }>;

const REPORT_ID = "6f1c2b4e-1111-4222-8333-944455556666";

async function analyze(page: Page, role: string) {
  await installApiMock(page, { authed: true, enrichment: FIXTURES.tor, role });
  await page.goto("/analyze");
  await page.getByLabel(/IOC \(indicator\)/i).fill(FIXTURES.tor.ioc);
  await page.getByRole("button", { name: /^Analiz Et$/i }).click();
}

async function openAllDetails(page: Page) {
  const toggles = page.getByRole("button", { name: /Detayları göster/ });
  while ((await toggles.count()) > 0) {
    await toggles.first().click();
  }
}

async function horizontalOverflow(page: Page): Promise<number> {
  return page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
}

async function expectEverydayWithoutSoc(page: Page) {
  await expect(page.getByTestId("everyday-report")).toBeVisible();
  await expect(page.getByTestId("analyst-report")).toHaveCount(0);
  await openAllDetails(page);
  const text = await page.locator("main").innerText();
  for (const forbidden of ["abuse_confidence_score", "malicious_count", "HTTP 403"]) {
    expect(text, forbidden).not.toContain(forbidden);
  }
}

for (const viewport of [
  { width: 1280, height: 900 },
  { width: 360, height: 800 },
  { width: 320, height: 800 },
]) {
  test.describe(`report roles @ ${viewport.width}px`, () => {
    test.use({ viewport });

    test("an admin account reads a saved report in technical detail, without analysis shortcuts", async ({ page }) => {
      await installApiMock(page, { authed: true, role: "admin" });
      await page.route(`**/api/v1/reports/${REPORT_ID}`, (route) =>
        route.fulfill({
          status: 200, contentType: "application/json",
          body: JSON.stringify({ report_id: REPORT_ID, format: "json", created_at: null, metadata: {}, content: FIXTURES.tor }),
        }),
      );
      await page.goto(`/reports/${REPORT_ID}`);
      await expect(page.getByTestId("analyst-report")).toBeVisible();
      await expect(page.getByTestId("session-role")).toHaveText("Yönetici");
      // A saved report states whose view it is (the analysis page does not).
      await expect(page.getByTestId("report-audience-notice")).toContainText("Yönetici");
      await expect(page.getByTestId("everyday-report")).toHaveCount(0);
      await expect(page.getByRole("button", { name: /^Analiz et:/ })).toHaveCount(0);
      await expect(page.getByRole("link", { name: "Analiz", exact: true })).toHaveCount(0);
      expect(await horizontalOverflow(page)).toBeLessThanOrEqual(0);
    });

    test("an unrecognised role gets the everyday report", async ({ page }) => {
      await analyze(page, "viewer");
      // The role is shown once, in the top bar; the result workspace does not repeat it.
      await expect(page.getByTestId("session-role")).toHaveText("Rol bilinmiyor");
      await expect(page.getByTestId("report-audience-notice")).toHaveCount(0);
      await expectEverydayWithoutSoc(page);
      expect(await horizontalOverflow(page)).toBeLessThanOrEqual(0);
    });

    test("an analyst account gets the SOC report with technical detail", async ({ page }) => {
      await analyze(page, "analyst");
      // The role is shown once, in the top bar; the result workspace does not repeat it.
      await expect(page.getByTestId("session-role")).toHaveText("SOC Ekip Üyesi");
      await expect(page.getByTestId("report-audience-notice")).toHaveCount(0);
      await expect(page.getByTestId("analyst-report")).toBeVisible();
      await expect(page.getByTestId("soc-summary")).toContainText("kısmi (4/5)");
      await expect(page.getByRole("region", { name: "Kaynak mutabakatı" })).toBeVisible();
      await expect(page.getByRole("link", { name: "T1090" })).toBeVisible();

      await openAllDetails(page);
      await expect(page.getByTestId("vt-engine-chart")).toBeVisible();
      await expect(page.getByRole("meter", { name: /AbuseIPDB/ })).toBeVisible();
      expect(await horizontalOverflow(page)).toBeLessThanOrEqual(0);
    });
  });
}

test.describe("session role in the top bar", () => {
  test.use({ viewport: { width: 1280, height: 900 } });

  for (const [role, label] of [
    ["admin", "Yönetici"],
    ["analyst", "SOC Ekip Üyesi"],
  ] as const) {
    test(`shows "${label}" for the ${role} account`, async ({ page }) => {
      await installApiMock(page, { authed: true, role });
      await page.goto("/");
      const header = page.getByRole("banner");
      await expect(header.getByTestId("session-role")).toHaveText(label);
      await expect(header.getByTestId("session-account")).toContainText("admin");
    });
  }

  test("logging in through the real /login form shows the account's role", async ({ page }) => {
    await installApiMock(page, { authed: false, role: "analyst" });
    await page.goto("/login");
    await page.getByLabel(/Kullanıcı Adı/i).fill("admin");
    await page.getByLabel(/Parola/i).fill("Adm1nPass");
    await page.getByRole("button", { name: /^Giriş Yap$/i }).click();
    await expect(page.getByRole("banner").getByTestId("session-role")).toHaveText("SOC Ekip Üyesi");
  });
});
