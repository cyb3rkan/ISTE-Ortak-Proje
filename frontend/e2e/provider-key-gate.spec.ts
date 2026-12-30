/**
 * Strict own-key mode on the analysis page: without a verified provider key
 * the form cannot be sent and the user is pointed to "API Key'lerim"; with
 * one, the page names the providers the analysis will use.
 */
import { expect, test } from "@playwright/test";

import { installApiMock } from "./mock";

test("without a verified key the analysis is blocked and links to API Key'lerim", async ({ page }) => {
  await installApiMock(page, { authed: true, providerKeys: "none" });
  const enrichCalls: string[] = [];
  page.on("request", (r) => r.url().includes("/api/v1/enrich") && enrichCalls.push(r.url()));
  await page.goto("/analyze");

  const gate = page.getByTestId("provider-key-gate");
  await expect(gate).toContainText("doğrulanmış bir provider API key'i gerekli");
  await expect(page.getByTestId("enrich-submit")).toBeDisabled();
  await page.getByTestId("enrich-ioc").fill("8.8.8.8");
  await page.getByTestId("enrich-ioc").press("Enter");
  expect(enrichCalls).toHaveLength(0);

  await gate.getByRole("link", { name: /API Key'lerim/ }).click();
  await expect(page).toHaveURL(/\/settings\/api-keys$/);
});

test("the bootstrap admin does not reach the analysis page", async ({ page }) => {
  await installApiMock(page, { authed: true, bootstrap: true });
  const keyCalls: string[] = [];
  page.on("request", (r) => r.url().includes("/me/provider-keys") && keyCalls.push(r.url()));
  await page.goto("/analyze");
  await expect(page).toHaveURL(/:\d+\/$/);
  await expect(page.getByRole("heading", { name: "Sistem", exact: true })).toBeVisible();
  await expect(page.getByTestId("enrich-submit")).toHaveCount(0);
  expect(keyCalls).toEqual([]);
});

test("with verified keys the page names the providers used", async ({ page }) => {
  await installApiMock(page, { authed: true });
  await page.goto("/analyze");
  const ready = page.getByTestId("provider-key-gate-ready");
  await expect(ready).toContainText("VirusTotal");
  await expect(ready).toContainText("AbuseIPDB");
  await expect(page.getByTestId("enrich-submit")).toBeEnabled();
});
