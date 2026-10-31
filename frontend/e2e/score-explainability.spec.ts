import { readFileSync } from "node:fs";

import { expect, test, type Page } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * Score explainability, evidence status and MITRE basis — rendered from
 * payloads produced by the real backend mappers (e2e/fixtures/scoring-dtos.json,
 * generated from deterministic provider fixtures; no provider calls).
 */
type Fixture = {
  ioc: string;
  risk: {
    score: number;
    breakdown: Record<string, number>;
    score_adjustments: Array<{ points: number }> | null;
  };
};

const FIXTURES = JSON.parse(
  readFileSync(new URL("./fixtures/scoring-dtos.json", import.meta.url), "utf-8"),
) as Record<"tor" | "email", Fixture>;

async function analyze(page: Page, fixture: Fixture) {
  // The technical score breakdown is the SOC analyst report.
  await installApiMock(page, { authed: true, enrichment: fixture, role: "analyst" });
  await page.goto("/analyze");
  await page.getByLabel(/IOC \(indicator\)/i).fill(fixture.ioc);
  await page.getByRole("button", { name: /^Analiz Et$/i }).click();
  await expect(page.getByTestId("evidence-status-banner")).toBeVisible();
}

for (const viewport of [
  { width: 1440, height: 900 },
  { width: 390, height: 844 },
  { width: 320, height: 800 },
]) {
  test.describe(`score explainability @ ${viewport.width}px`, () => {
    test.use({ viewport });

    test("Tor exit node: contributions reconcile, partial coverage, MITRE basis", async ({ page }) => {
      const fx = FIXTURES.tor;
      await analyze(page, fx);

      const banner = page.getByTestId("evidence-status-banner");
      await expect(banner).toHaveAttribute("role", "status");
      await expect(banner).toContainText("Kısmi kapsam");
      await expect(banner).toContainText("4/5");
      await expect(banner).toContainText("Shodan");

      // Displayed provider rows sum to the displayed total and the backend score.
      const rows = await page
        .locator("li")
        .filter({ has: page.getByRole("progressbar", { name: /skor katkısı/ }) })
        .allInnerTexts();
      const shown = rows.reduce((sum, t) => sum + Number(/(\d+)\s*puan/.exec(t)![1]), 0);
      const adj = (fx.risk.score_adjustments ?? []).reduce((s, a) => s + a.points, 0);
      expect(shown + adj).toBe(fx.risk.score);
      await expect(page.getByTestId("breakdown-total")).toContainText(`${fx.risk.score} puan`);
      await expect(page.getByTestId("breakdown-unexplained")).toHaveCount(0);

      // No C2 claim; Tor proxy is labelled as contextual with its evidence.
      await expect(page.getByText("T1071")).toHaveCount(0);
      const proxy = page.locator("[data-basis='contextual']").first();
      await expect(proxy).toHaveText("Contextual");
      await expect(proxy).toHaveAttribute("title", /kanıtlamaz/);
      await expect(page.getByText(/Evidence: AbuseIPDB: Tor exit node\./)).toBeVisible();
      await expect(page.getByTestId("mitre-basis-note")).toBeVisible();

      // Shodan 403 is shown as unavailable, not as a threat.
      await expect(page.getByText("Erişilemedi", { exact: true })).toBeVisible();

      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(overflow).toBeLessThanOrEqual(0);
    });

    test("no provider data is never presented as a clean LOW verdict", async ({ page }) => {
      await analyze(page, FIXTURES.email);
      const banner = page.getByTestId("evidence-status-banner");
      await expect(banner).toContainText("Yetersiz veri");
      await expect(banner).toContainText("güvenli olduğu anlamına gelmez");
      await expect(page.getByTestId("mitre-empty")).toBeVisible();

      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(overflow).toBeLessThanOrEqual(0);
    });
  });
}
