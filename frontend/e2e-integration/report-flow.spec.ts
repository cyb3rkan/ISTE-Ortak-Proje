import { expect, test, type Page } from "@playwright/test";

/**
 * Report workflow against the real backend: analyse an IOC (every analysis
 * saves a JSON report), follow the link from the result, and read the
 * persisted report (EnrichmentService + ReportStore are real).
 *
 * The analyst account sees the technical report, which includes the raw
 * stored report ("Ham rapor · <format>"). Reports belong to the account that
 * saved them: anyone else — an administrator included — gets "not found".
 */
const API = "http://127.0.0.1:8765/api/v1";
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

async function saveReport(page: Page): Promise<string> {
  await page.getByRole("link", { name: /^Analiz$/ }).first().click();
  await page.getByLabel(/IOC \(indicator\)/i).fill("evil.example.com");
  await page.getByRole("button", { name: /^Analiz Et$/ }).click();

  const link = page.getByRole("link", { name: /Raporu görüntüle/ });
  await expect(link).toBeVisible();
  await link.click();
  await expect(page).toHaveURL(/\/reports\/[0-9a-f-]{36}$/);
  return page.url();
}

test("an analysis is saved as json and links to the report page", async ({ page }) => {
  await signIn(page, ANALYST);
  await saveReport(page);

  await expect(page.getByText("Ham rapor · json")).toBeVisible();
  await expect(page.getByText(/evil\.example\.com/).first()).toBeVisible();
  // The test server has no AI: the control says so and stays off.
  const comment = page.getByTestId("ai-comment");
  await expect(comment).toContainText("Yapay zekâ yorumu şu anda kapalı.");
  await expect(comment.getByRole("button", { name: "Yapay zekâ yorumu al" })).toBeDisabled();
});

test("an older markdown report still opens and says why it takes no AI comment", async ({ page, request }) => {
  // The web interface saves JSON only; the API still accepts markdown.
  const login = await request.post(`${API}/auth/login`, { data: { username: ANALYST, password: PASS } });
  const { access_token: token } = (await login.json()) as { access_token: string };
  const saved = await request.post(`${API}/enrich`, {
    headers: { Authorization: `Bearer ${token}` },
    data: { ioc: "evil.example.com", ioc_type: "auto", save_report_format: "markdown" },
  });
  const { report_id: id } = (await saved.json()) as { report_id: string };

  await signIn(page, ANALYST);
  await page.goto(`/reports/${id}`);
  await expect(page.getByText("Ham rapor · markdown")).toBeVisible();
  await expect(page.getByText(/evil\.example\.com/).first()).toBeVisible();
  await expect(page.getByTestId("ai-comment-format")).toContainText("yalnızca JSON raporlara eklenir");
  await expect(page.getByTestId("ai-comment")).toHaveCount(0);
});

test("a saved report is not readable by another account, not even an admin", async ({
  page,
}) => {
  await signIn(page, ANALYST);
  const reportUrl = await saveReport(page);
  await expect(page.getByText("Ham rapor · json")).toBeVisible();

  await page.getByRole("button", { name: /Çıkış Yap/ }).first().click();
  await signIn(page, ADMIN);
  await page.goto(reportUrl);

  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText(/evil\.example\.com/)).toHaveCount(0);
});

test("every analysis has its own report, without asking for it", async ({ page }) => {
  await signIn(page, ANALYST);
  await page.getByRole("link", { name: /^Analiz$/ }).first().click();
  await page.getByLabel(/IOC \(indicator\)/i).fill("8.8.8.8");
  await page.getByRole("button", { name: /^Analiz Et$/ }).click();
  await expect(page.getByText("LOW").first()).toBeVisible();
  const link = page.getByRole("link", { name: /Raporu görüntüle/ });
  const first = await link.getAttribute("href");
  await page.getByRole("button", { name: /^Analiz Et$/ }).click();
  await expect(link).not.toHaveAttribute("href", first!);
});
