import { expect, test, type Page } from "@playwright/test";

/**
 * Scoring explainability through the REAL backend: fixture provider data is
 * scored by the real RiskScorer / MITREMapper / offline analyzer and
 * serialised by the real DTO mappers (tests/integration/e2e_server.py
 * `_SCORED_FIXTURES`). No provider or AI API is contacted.
 *
 * The score breakdown is part of the technical (SOC) report, shown to the
 * analyst role only, so these checks sign in as the seeded analyst.
 */
const USER = "e2e-analyst";
const PASS = "E2E-Integration-Pass-1!";

test.beforeEach(async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel(/Kullanıcı Adı/i).fill(USER);
  await page.getByLabel(/Parola/i).fill(PASS);
  await page.getByRole("button", { name: /^Giriş Yap$/ }).click();
  await expect(page.getByRole("button", { name: /Çıkış Yap/ }).first()).toBeVisible();
});

async function analyze(page: Page, ioc: string) {
  await page.getByRole("link", { name: /^Analiz$/ }).first().click();
  await page.getByLabel(/IOC \(indicator\)/i).fill(ioc);
  const response = page.waitForResponse(
    (r) => r.url().endsWith("/api/v1/enrich") && r.request().method() === "POST",
  );
  await page.getByRole("button", { name: /^Analiz Et$/ }).click();
  const body = await (await response).json();
  await expect(page.getByTestId("breakdown-total").or(page.getByTestId("breakdown-unavailable"))).toBeVisible();
  return body;
}

function reconciles(risk: {
  score: number;
  breakdown?: Record<string, number> | null;
  score_adjustments?: Array<{ points: number }> | null;
}) {
  const providers = Object.values(risk.breakdown ?? {}).reduce((s, v) => s + v, 0);
  const adj = (risk.score_adjustments ?? []).reduce((s, a) => s + a.points, 0);
  return providers + adj === risk.score;
}

test("Tor exit node: 44/100 fully explained, partial coverage, no C2 claim", async ({ page }) => {
  const body = await analyze(page, "185.220.101.1");
  expect(body.risk.score).toBe(44);
  expect(reconciles(body.risk)).toBe(true);
  expect(body.risk.evidence_status).toBe("partial");
  expect(body.risk.unavailable_providers).toEqual(["Shodan"]);
  expect(body.mitre.map((m: { technique_id: string }) => m.technique_id)).not.toContain("T1071");

  await expect(page.getByTestId("breakdown-total")).toContainText("44 puan");
  await expect(page.getByTestId("evidence-status-banner")).toContainText("Shodan");
  await expect(page.locator("[data-basis='contextual']")).toHaveText("Contextual");
  // Fallback guidance is actionable and not a copy of the evidence list.
  await expect(page.getByText(/Tor çıkış düğümü trafiğini/).first()).toBeVisible();
});

test("generic URL with OTX mentions only is not double counted", async ({ page }) => {
  const body = await analyze(page, "https://example.com/");
  expect(body.risk.score).toBe(15);
  expect(body.risk.level).toBe("LOW");
  expect(body.risk.evidence_strength).toBe("weak");
  expect(reconciles(body.risk)).toBe(true);
  expect(body.mitre).toEqual([]);
  await expect(page.getByTestId("breakdown-total")).toContainText("15 puan");
  await expect(page.getByTestId("breakdown-unexplained")).toHaveCount(0);
});

test("email with no provider data is flagged as insufficient", async ({ page }) => {
  const body = await analyze(page, "security@example.com");
  expect(body.risk.score).toBe(0);
  expect(body.risk.level).toBe("LOW");
  expect(body.risk.evidence_status).toBe("insufficient_data");
  await expect(page.getByTestId("evidence-status-banner")).toContainText("Yetersiz veri");
});
