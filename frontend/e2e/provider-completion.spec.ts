import { expect, test } from "@playwright/test";

import { batchAnswer, json, mockBatch, row } from "./completion-fixtures";
import { installApiMock } from "./mock";

/**
 * Missing provider answers completed later (VirusTotal rate limit), on a fake
 * clock with a mocked API — no real provider is contacted.
 *
 * Set SHOTS_DIR to also save desktop and phone screenshots.
 */
const SHOTS_DIR = process.env.SHOTS_DIR;

const PENDING_IPS = ["45.33.32.1", "45.33.32.2", "45.33.32.3", "45.33.32.4", "45.33.32.5", "45.33.32.6"];
const FAILED_IP = "45.33.32.7";
const MINOR_IP = "45.33.32.8";
const HIGH_IP = "203.0.113.9";
const ALL = [...PENDING_IPS, FAILED_IP, MINOR_IP, HIGH_IP];

function firstResponse() {
  return batchAnswer([
    ...PENDING_IPS.map((ip) => row(ip, "pending")),
    row(FAILED_IP, "failed"),
    row(MINOR_IP, "minor"),
    row(HIGH_IP, "high"),
  ]);
}

for (const viewport of [
  { name: "desktop", width: 1280, height: 900 },
  { name: "phone", width: 375, height: 800 },
]) {
  test.describe(`provider completion @ ${viewport.width}px`, () => {
    test.use({ viewport: { width: viewport.width, height: viewport.height } });

    test("batch: estimate, first results at once, then completion with Durdur / Devam et", async ({ page }) => {
      await page.clock.install({ time: new Date("2026-12-26T09:00:00Z") });
      const { completionBodies } = await mockBatch(page, firstResponse());
      await page.goto("/analyze/batch");
      await page.getByRole("textbox").fill(ALL.join("\n"));
      await expect(page.getByTestId("batch-estimate")).toContainText("2 dk");
      await page.getByTestId("batch-submit").click();

      const progress = page.getByTestId("completion-progress");
      await expect(progress).toContainText("1 / 9 tamamlandı");
      await expect(progress).toContainText("1 tamamlanamadı");
      await expect(page.getByText("VirusTotal bekleniyor")).toHaveCount(6);
      await expect(page.getByText("VirusTotal tamamlanamadı")).toHaveCount(1);
      const minorRow = page.getByRole("row").filter({ hasText: MINOR_IP });
      await expect(minorRow.getByText("Shodan bekleniyor")).toBeVisible();
      await expect(minorRow.getByText("LOW")).toBeVisible();
      for (const ip of [...PENDING_IPS, FAILED_IP]) {
        await expect(page.getByRole("row").filter({ hasText: ip }).getByText("LOW")).toHaveCount(0);
      }
      await expect(progress.getByRole("button", { name: "Durdur" })).toBeVisible();

      if (SHOTS_DIR) {
        await progress.scrollIntoViewIfNeeded();
        await page.screenshot({ path: `${SHOTS_DIR}/batch-${viewport.name}.png`, fullPage: true });
      }

      await page.clock.runFor(20_000);
      await expect(progress).toContainText("5 / 9 tamamlandı");
      expect(completionBodies[0]).toMatchObject({ iocs: PENDING_IPS.slice(0, 4), use_cache: true });

      await progress.getByRole("button", { name: "Durdur" }).click();
      await expect(progress).toContainText("durduruldu");
      await page.clock.runFor(120_000);
      expect(completionBodies).toHaveLength(1);

      await progress.getByRole("button", { name: "Devam et" }).click();
      await page.clock.runFor(1_000);
      await expect(progress).toContainText("8 / 9 tamamlandı");
      await expect(progress).toContainText("Tamamlama bitti; 1 satır tamamlanamadı");
      expect(completionBodies[1]).toMatchObject({ iocs: [PENDING_IPS[4], PENDING_IPS[5], MINOR_IP], use_cache: true });
      await expect(page.getByText("VirusTotal bekleniyor")).toHaveCount(0);

      if (SHOTS_DIR) {
        await page.screenshot({ path: `${SHOTS_DIR}/batch-${viewport.name}-done.png`, fullPage: true });
      }
    });

    test("single: the missing source is named and 'Eksikleri tamamla' completes it", async ({ page }) => {
      await page.clock.install({ time: new Date("2026-12-26T09:00:00Z") });
      await installApiMock(page, { authed: true, role: "user" });
      const bodies: Array<Record<string, unknown>> = [];
      await page.route("**/api/v1/enrich", (route) => {
        bodies.push(route.request().postDataJSON() as Record<string, unknown>);
        return json(route, bodies.length === 1 ? row("198.51.100.7", "pending") : row("198.51.100.7", "done"));
      });
      await page.goto("/analyze");
      await page.getByTestId("enrich-ioc").fill("198.51.100.7");
      await page.getByTestId("enrich-submit").click();

      const notice = page.getByTestId("completion-notice");
      await expect(notice).toContainText("VirusTotal bekleniyor");
      await expect(page.getByTestId("verdict-hero")).not.toContainText("Düşük risk");
      const button = notice.getByRole("button", { name: /Eksikleri tamamla/ });
      await expect(button).toBeDisabled();

      if (SHOTS_DIR) {
        await page.screenshot({ path: `${SHOTS_DIR}/single-${viewport.name}.png`, fullPage: true });
      }

      await page.clock.runFor(20_000);
      await expect(button).toBeEnabled();
      await button.click();
      await expect(notice).toHaveCount(0);
      await expect(page.getByTestId("verdict-hero")).toContainText("Düşük risk");
      expect(bodies[1]).toMatchObject({ ioc: "198.51.100.7", use_cache: true });
    });
  });
}
