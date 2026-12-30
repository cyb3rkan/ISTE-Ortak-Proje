import { expect, test, type BrowserContext, type Page } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * "Hesap aç" / "Key sayfasını aç" on desktop and at 390 px. The API is mocked
 * and every other host is answered here, so no provider is contacted.
 * `KEY_LINK_SHOTS=<klasör>` saves the screenshots there.
 */
const SHOTS = process.env.KEY_LINK_SHOTS;
const RAW_KEY = "ornek-key-0123456789-abcdef";
const PROVIDERS = {
  virustotal: ["VirusTotal", "https://www.virustotal.com/gui/join-us", "https://www.virustotal.com/gui/my-apikey"],
  abuseipdb: ["AbuseIPDB", "https://www.abuseipdb.com/register", "https://www.abuseipdb.com/account/api/keys"],
  shodan: ["Shodan", "https://account.shodan.io/register", "https://account.shodan.io/"],
  otx: ["AlienVault OTX", "https://otx.alienvault.com/#signup", "https://otx.alienvault.com/settings"],
  crowdsec: ["CrowdSec", "https://app.crowdsec.net/sign-up", "https://app.crowdsec.net/settings/cti-api-keys"],
  zerobounce: ["ZeroBounce", "https://www.zerobounce.net/members/signin/register", "https://www.zerobounce.net/members/API"],
} as const;
type Provider = keyof typeof PROVIDERS;
const IDS = Object.keys(PROVIDERS) as Provider[];

interface Outside {
  url: string;
  referer: string | undefined;
}

/** Answers every request that would leave the machine. */
async function stayLocal(context: BrowserContext): Promise<Outside[]> {
  const outside: Outside[] = [];
  await context.route((url) => url.hostname !== "127.0.0.1", (route) => {
    const request = route.request();
    outside.push({ url: request.url(), referer: request.headers().referer });
    return route.fulfill({ status: 200, contentType: "text/html", body: "<title>taklit</title>" });
  });
  return outside;
}

async function open(page: Page, provider: Provider, saved: readonly Provider[] = []) {
  await installApiMock(page, { authed: true, role: "user" });
  await page.route("**/api/v1/me/provider-keys", (route) =>
    route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        encryption_configured: true,
        keys: IDS.map((id) => ({
          provider: id, name: PROVIDERS[id][0], status: saved.includes(id) ? "verified" : "not_configured",
          last4: saved.includes(id) ? "a1b2" : null, updated_at: null, checked_at: null, server_key_configured: false,
        })),
      }),
    }),
  );
  await page.goto(`/settings/api-keys#provider-${provider}`);
  const card = page.getByTestId(`provider-key-${provider}`);
  await expect(card).toBeFocused();
  return card;
}

async function noSidewaysScroll(page: Page) {
  const over = await page.evaluate(() =>
    [document.documentElement, document.querySelector("main")!].map((el) => el.scrollWidth - el.clientWidth));
  expect(Math.max(...over)).toBeLessThanOrEqual(0);
}

async function shot(page: Page, name: string, testId: string | null) {
  if (!SHOTS) return;
  const size = page.viewportSize()!;
  // Only <main> scrolls: grow the window until all of it fits, then restore it.
  const hidden = await page.evaluate(() => {
    const main = document.querySelector("main")!;
    return main.scrollHeight - main.clientHeight;
  });
  await page.setViewportSize({ width: size.width, height: size.height + Math.max(0, hidden) });
  const target = testId ? page.getByTestId(testId) : page.getByRole("navigation", { name: "Provider key'leri" });
  await target.screenshot({ path: `${SHOTS}/${name}.png` });
  await page.setViewportSize(size);
}

for (const { name, viewport } of [
  { name: "masaustu", viewport: { width: 1280, height: 900 } },
  { name: "telefon-390", viewport: { width: 390, height: 844 } },
]) {
  test.describe(name, () => {
    test.use({ viewport });

    test("every provider without a key: two buttons that fit", async ({ page, context }) => {
      await stayLocal(context);
      await open(page, "virustotal");
      for (const id of IDS) {
        await page.getByRole("button", { name: new RegExp(`^${PROVIDERS[id][0]} —`) }).click();
        const links = page.getByTestId(`provider-key-${id}`).getByTestId("key-access").getByRole("link");
        await expect(links).toHaveCount(2);
        // Both at once: on a phone the page may still be scrolling to the card.
        const [first, second] = await links.evaluateAll((all) =>
          all.map((a) => {
            const { x, y, width, height } = a.getBoundingClientRect();
            return { x, y, width, height };
          }));
        for (const box of [first, second]) {
          expect(box.x).toBeGreaterThanOrEqual(0);
          expect(box.x + box.width).toBeLessThanOrEqual(viewport.width);
          expect(box.height).toBeGreaterThanOrEqual(44);
        }
        if (viewport.width === 390) expect(second.y).toBeGreaterThanOrEqual(first.y + first.height);
        else expect(second.y).toBe(first.y);
        await noSidewaysScroll(page);
        if (["virustotal", "crowdsec", "zerobounce"].includes(id)) await shot(page, `kart-${id}-keysiz-${name}`, `provider-key-${id}`);
      }
      await expect(page.getByText("Buradan başla")).toHaveCount(2);
      await shot(page, `liste-buradan-basla-${name}`, null);
    });

    test("CrowdSec with a key: small link and the quota note", async ({ page, context }) => {
      await stayLocal(context);
      const card = await open(page, "crowdsec", ["crowdsec", "virustotal"]);
      await expect(card.getByTestId("key-access")).toHaveCount(0);
      await expect(card.getByRole("link", { name: /Key sayfasını aç/ })).toHaveAttribute("href", PROVIDERS.crowdsec[2]);
      await expect(card.getByTestId("key-quota")).toContainText("ayda 120 sorgu");
      await expect(page.getByText("Buradan başla")).toHaveCount(1);
      await noSidewaysScroll(page);
      await shot(page, `kart-crowdsec-keyli-${name}`, "provider-key-crowdsec");
    });

    test("guide page", async ({ page, context }) => {
      await stayLocal(context);
      await installApiMock(page, { authed: true, role: "user" });
      await page.goto("/settings/api-keys/guides/crowdsec");
      await expect(page.getByTestId("key-access").getByRole("link")).toHaveCount(2);
      await noSidewaysScroll(page);
      await shot(page, `rehber-crowdsec-${name}`, "provider-guide");
    });
  });
}

test("both links open a new tab at the exact address, without a referrer", async ({ page, context }) => {
  const outside = await stayLocal(context);
  const card = await open(page, "virustotal");
  await expect(card).toBeVisible();
  for (const id of IDS) {
    await page.getByRole("button", { name: new RegExp(`^${PROVIDERS[id][0]} —`) }).click();
    for (const index of [0, 1]) {
      const opened = context.waitForEvent("page");
      await page.getByTestId(`provider-key-${id}`).getByTestId("key-access").getByRole("link").nth(index).click();
      const tab = await opened;
      await tab.waitForURL(PROVIDERS[id][index + 1]);
      expect(await tab.evaluate(() => window.opener)).toBeNull();
      await tab.close();
    }
  }
  expect(outside.filter((r) => r.referer !== undefined)).toEqual([]);
});

test("the typed key and the provider survive a visit to the key page, also when the access token expired", async ({ page, context }) => {
  await stayLocal(context);
  const card = await open(page, "otx");
  await card.getByLabel("API key").fill(RAW_KEY);

  const opened = context.waitForEvent("page");
  await card.getByRole("link", { name: /Key sayfasını aç/ }).click();
  const tab = await opened;
  await tab.waitForURL(PROVIDERS.otx[2]);

  // Coming back: the account check gets a 401 once and renews the session.
  let refused = 0;
  await page.route("**/api/v1/auth/me", (route) => {
    refused += 1;
    return refused === 1
      ? route.fulfill({ status: 401, contentType: "application/json", body: JSON.stringify({ detail: "expired" }) })
      : route.fallback();
  });
  const renewed = page.waitForResponse((r) => r.url().endsWith("/auth/refresh"));
  await tab.close();
  await page.bringToFront();
  // Headless tabs are never hidden, so the browser's own event is sent by hand.
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  expect((await renewed).ok()).toBe(true);
  await page.waitForLoadState("networkidle");

  await expect(card.getByLabel("API key")).toHaveValue(RAW_KEY);
  await expect(page.getByRole("button", { name: /^AlienVault OTX —/ })).toHaveAttribute("aria-pressed", "true");
});
