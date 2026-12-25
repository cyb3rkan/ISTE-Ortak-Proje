import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";
import type { Page, Route } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * Batch analysis: a short summary first, then the detailed report of the IOC
 * the user picks, at the detail level of the account role. Every API call is
 * mocked (`installApiMock` plus a batch route registered on top of it).
 */
const FIXTURES = JSON.parse(
  readFileSync(new URL("./fixtures/scoring-dtos.json", import.meta.url), "utf-8"),
) as Record<"tor" | "email", { ioc: string; meta?: Record<string, unknown> }>;

const REPORT_ID = "6f1c2b4e-1111-4222-8333-944455556666";

function json(route: Route, body: unknown) {
  return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
}

async function runBatch(page: Page, role: string, audience: string) {
  await installApiMock(page, { authed: true, enrichment: FIXTURES.tor, role });
  const results = [FIXTURES.tor, FIXTURES.email].map((dto) => ({
    ...dto,
    meta: { ...(dto.meta ?? {}), audience },
  }));
  // Registered after installApiMock, so these handlers win for their paths.
  await page.route("**/api/v1/enrich/batch", (route) =>
    json(route, {
      results,
      errors: [],
      summary: { total: 2, unique: 2, success: 2, failed: 0, duplicates_removed: 0 },
    }),
  );
  await page.route("**/api/v1/enrich", (route) =>
    json(route, { ...FIXTURES.tor, report_id: REPORT_ID }),
  );
  await page.goto("/analyze/batch");
  await page.getByRole("textbox").fill(`${FIXTURES.tor.ioc}\n${FIXTURES.email.ioc}`);
  await page.getByTestId("batch-submit").click();
  await expect(page.getByText("Toplu Sonuçlar")).toBeVisible();
}

for (const viewport of [
  { width: 1280, height: 900 },
  { width: 375, height: 800 },
]) {
  test.describe(`batch detail @ ${viewport.width}px`, () => {
    test.use({ viewport });

    test("summary first; a plain account opens the plain report of the chosen IOC", async ({ page }) => {
      await runBatch(page, "user", "everyday");
      await expect(page.getByTestId("batch-detail-panel")).toHaveCount(0);

      await page.getByRole("button", { name: `${FIXTURES.email.ioc} için detaylı raporu göster` }).click();
      const panel = page.getByTestId("batch-detail-panel");
      await expect(panel).toBeVisible();
      await expect(panel.getByTestId("everyday-report")).toBeVisible();
      await expect(panel.getByTestId("analyst-report")).toHaveCount(0);

      await panel.getByRole("button", { name: "Kapat" }).click();
      await expect(page.getByTestId("batch-detail-panel")).toHaveCount(0);
    });

    test("an analyst opens the technical report and can save it", async ({ page }) => {
      await runBatch(page, "analyst", "analyst");
      await page.getByRole("button", { name: `${FIXTURES.tor.ioc} için detaylı raporu göster` }).click();
      const panel = page.getByTestId("batch-detail-panel");
      await expect(panel.getByTestId("analyst-report")).toBeVisible();

      await panel.getByRole("button", { name: "Raporu kaydet" }).click();
      await expect(panel.getByRole("link", { name: "Kaydedilen raporu aç" })).toHaveAttribute(
        "href",
        `/reports/${REPORT_ID}`,
      );
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(overflow).toBeLessThanOrEqual(0);
    });
  });
}
