import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

import { batchAnswer, json, row } from "./completion-fixtures";
import { installApiMock } from "./mock";

/**
 * CrowdSec on the API key page, in an IP report and in a batch, on desktop
 * and phone. Every answer is mocked (no CrowdSec request). With SHOTS_DIR set
 * each test also saves screenshots of the whole content.
 */
const SHOTS_DIR = process.env.SHOTS_DIR;
const SCREENS = [
  { name: "masaustu", viewport: { width: 1280, height: 900 } },
  { name: "telefon", viewport: { width: 375, height: 800 } },
];

const IPS = Array.from({ length: 24 }, (_, i) => `45.33.32.${i + 1}`);

const CONTRACT = readFileSync(new URL("../../docs/tr/providers/crowdsec-api-contract.md", import.meta.url), "utf-8");
/** The contract's own example answer (the last JSON block). */
const EXAMPLE = JSON.parse([...CONTRACT.matchAll(/```json\r?\n([\s\S]*?)```/g)].at(-1)![1]);

const REPORT = {
  ...EXAMPLE,
  risk: {
    ...EXAMPLE.risk, detection_confidence: 0.4, evidence_status: "complete",
    provider_coverage: { queried: 2, responded: 2, failed: 0, not_found: 0 },
  },
  providers: [
    { name: "VirusTotal", status: "success", data_summary: { malicious_count: 0, suspicious_count: 0, total_engines: 91, asn: 64500, country: "FR" }, error: null, response_time_ms: 320 },
    ...EXAMPLE.providers,
  ],
  mitre: [], ai_analysis: null, report_id: null, completion: null,
  meta: { audience: "analyst", timestamp: "2026-12-28T10:00:00Z", request_id: "e2e-crowdsec" },
};

async function keys(page: Page, crowdsec: "verified" | "not_configured") {
  const names = { virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", shodan: "Shodan", otx: "AlienVault OTX", crowdsec: "CrowdSec", zerobounce: "ZeroBounce" };
  await page.route("**/api/v1/me/provider-keys", (route) =>
    json(route, {
      encryption_configured: true,
      keys: Object.entries(names).map(([provider, name]) => {
        const status = provider === "crowdsec" ? crowdsec : provider === "virustotal" || provider === "abuseipdb" ? "verified" : "not_configured";
        return { provider, name, status, last4: status === "verified" ? "a1b2" : null, updated_at: null, checked_at: null, server_key_configured: false };
      }),
    }),
  );
}

/** Nothing may widen the page; then the optional screenshot. */
async function settle(page: Page, name: string) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  if (!SHOTS_DIR) return;
  // Only <main> scrolls: grow the window until all of it fits, then restore it.
  const size = page.viewportSize()!;
  const hidden = await page.evaluate(() => {
    const main = document.querySelector("main")!;
    main.scrollTo(0, 0);
    return main.scrollHeight - main.clientHeight;
  });
  await page.setViewportSize({ width: size.width, height: size.height + Math.max(0, hidden) });
  await page.screenshot({ path: `${SHOTS_DIR}/${name}.png` });
  await page.setViewportSize(size);
}

for (const { name, viewport } of SCREENS) {
  test.describe(name, () => {
    test.use({ viewport });

    test("API key page: logo, short steps and the monthly quota", async ({ page }) => {
      await installApiMock(page, { authed: true, role: "user" });
      await keys(page, "not_configured");
      await page.goto("/settings/api-keys#provider-crowdsec");
      const card = page.getByTestId("provider-key-crowdsec");
      await expect(card.getByTestId("key-quick-steps").getByRole("listitem")).toHaveCount(3);
      await expect(card.getByTestId("key-quota")).toContainText("Ücretsiz anahtar ayda 120 sorgu");
      const logo = card.locator("img");
      await expect.poll(() => logo.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(128);
      await settle(page, `api-key-${name}`);
    });

    test("IP report: Turkish reputation, noise apart from the verdict", async ({ page }) => {
      await installApiMock(page, { authed: true, role: "analyst", enrichment: REPORT });
      await keys(page, "verified");
      await page.goto("/analyze");
      await page.getByRole("textbox").first().fill("203.0.113.7");
      await page.getByRole("button", { name: /^Analiz Et/ }).click();
      await expect(page.getByTestId("verdict-hero")).toBeVisible();
      const context = page.getByTestId("crowdsec-context");
      await expect(context).toContainText("Zararlı");
      await expect(context.getByTestId("crowdsec-noise")).toContainText("tek başına zararlı kararı değildir");
      await settle(page, `ip-raporu-${name}`);
      if (SHOTS_DIR) await context.screenshot({ path: `${SHOTS_DIR}/ip-raporu-crowdsec-${name}.png` });
    });

    test("batch: queries before starting, a calm note when the quota is used up", async ({ page }) => {
      await installApiMock(page, { authed: true, role: "user" });
      await keys(page, "verified");
      const quota = { name: "CrowdSec", state: "failed", reason: "monthly_quota", retry_after_seconds: null, attempts: 0, max_attempts: 3 };
      const results = IPS.slice(0, 6).map((ip, i) =>
        i < 2 ? row(ip, "done") : { ...row(ip, "done"), completion: { state: "failed", retryable: false, retry_after_seconds: null, providers: [quota] } },
      );
      await page.route("**/api/v1/enrich/batch", (route) => json(route, batchAnswer(results as ReturnType<typeof row>[])));
      await page.goto("/analyze/batch");
      await page.getByRole("textbox").fill(IPS.join("\n"));
      await expect(page.getByTestId("batch-crowdsec-quota")).toContainText("en fazla 24 CrowdSec sorgusu");
      await settle(page, `toplu-once-${name}`);
      await page.getByTestId("batch-submit").click();
      await expect(page.getByTestId("batch-monthly-quota")).toContainText("CrowdSec aylık kotası dolmuş olabilir");
      await expect(page.locator("[data-completion='minor']")).toHaveCount(4);
      await expect(page.getByTestId("completion-progress")).toHaveCount(0);
      await settle(page, `toplu-kota-${name}`);
    });
  });
}
