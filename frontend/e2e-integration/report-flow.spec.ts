import { expect, test, type Page } from "@playwright/test";

/**
 * Report workflow against the real backend: analyse an IOC with
 * "Rapor kaydet" selected, follow the link from the result, and read the
 * persisted report (EnrichmentService + ReportStore are real).
 *
 * The analyst account sees the technical report, which includes the raw
 * stored report ("Ham rapor · <format>"). Reports belong to the account that
 * saved them: anyone else — an administrator included — gets "not found".
 */
const ADMIN = "e2e-admin";
const ANALYST = "e2e-analyst";
const PASS = "E2E-Integration-Pass-1!";

async function signIn(page: Page, username: string) {
  await page.goto("/login");
  await page.getByLabel(/Kullanıcı Adı/i).fill(username);
  await page.getByLabel(/Parola/i).fill(PASS);
  await page.getByRole("button", { name: /^Giriş Yap$/ }).click();
  await expect(page.getByRole("button", { name: /Çıkış Yap/ }).first()).toBeVisible();
}

async function saveReport(page: Page, label: "Markdown" | "JSON"): Promise<string> {
  await page.getByRole("link", { name: /^Analiz$/ }).first().click();
  await page.getByLabel(/IOC \(indicator\)/i).fill("evil.example.com");
  await page.getByLabel(/Rapor kaydet/i).selectOption({ label });
  await page.getByRole("button", { name: /^Analiz Et$/ }).click();

  const link = page.getByRole("link", { name: /Raporu görüntüle/ });
  await expect(link).toBeVisible();
  await link.click();
  await expect(page).toHaveURL(/\/reports\/[0-9a-f-]{36}$/);
  return page.url();
}

for (const [label, format] of [["Markdown", "markdown"], ["JSON", "json"]] as const) {
  test(`saving a ${format} report links to the report page`, async ({ page }) => {
    await signIn(page, ANALYST);
    await saveReport(page, label);

    await expect(page.getByText(`Ham rapor · ${format}`)).toBeVisible();
    await expect(page.getByText(/evil\.example\.com/).first()).toBeVisible();
  });
}

test("a saved report is not readable by another account, not even an admin", async ({
  page,
}) => {
  await signIn(page, ANALYST);
  const reportUrl = await saveReport(page, "JSON");
  await expect(page.getByText("Ham rapor · json")).toBeVisible();

  await page.getByRole("button", { name: /Çıkış Yap/ }).first().click();
  await signIn(page, ADMIN);
  await page.goto(reportUrl);

  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText(/evil\.example\.com/)).toHaveCount(0);
});

test("analysing without saving shows no report link", async ({ page }) => {
  await signIn(page, ANALYST);
  await page.getByRole("link", { name: /^Analiz$/ }).first().click();
  await page.getByLabel(/IOC \(indicator\)/i).fill("8.8.8.8");
  await page.getByRole("button", { name: /^Analiz Et$/ }).click();
  await expect(page.getByText("LOW").first()).toBeVisible();
  await expect(page.getByRole("link", { name: /Raporu görüntüle/ })).toHaveCount(0);
});
