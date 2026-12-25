/**
 * The app shell scrolls in exactly one place: `<main>`.
 *
 * Regression: visually hidden text (`sr-only`, i.e. `position: absolute`)
 * deep inside a long page had no positioned ancestor, so it was laid out
 * against the document, escaped `<main>`'s overflow clipping and stretched
 * the document. The window then scrolled too: top bar and sidebar slid away,
 * the mobile navigation ended up mid-page and a blank area appeared. Seen on
 * "API Key'lerim" (one "(yeni sekmede açılır)" per provider card).
 */
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

const USER = { username: "ayse", role: "user", email: "ayse@example.com", email_verified: true };
const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "greynoise", "zerobounce"];
const KEYS = {
  encryption_configured: true,
  keys: IDS.map((provider, i) => ({
    provider, name: provider, status: i === 0 ? "verified" : "not_configured",
    last4: i === 0 ? "a1b2" : null, updated_at: null, checked_at: null, server_key_configured: true,
  })),
};

async function mockSignedInUser(page: Page) {
  await page.route("**/api/v1/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    const body = path.endsWith("/auth/refresh")
      ? { access_token: "t", token_type: "bearer", expires_in: 900, user: USER }
      : path.endsWith("/auth/me")
        ? USER
        : path.endsWith("/health")
          ? { status: "ok", version: "2.0.0", providers_configured: 6, ai_enabled: false }
          : path.includes("/me/provider-keys")
            ? KEYS
            : {};
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
  });
}

for (const [label, viewport] of [
  // Short enough that the (now compact) master/detail page still overflows <main>.
  ["desktop", { width: 1366, height: 560 }],
  ["mobile", { width: 375, height: 740 }],
] as const) {
  test(`API Key'lerim scrolls inside <main> only @ ${label}`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await mockSignedInUser(page);
    await page.goto("/settings/api-keys");
    // One provider's detail at a time: open the last one in the list (on phones this
    // also scrolls <main> down to the detail — the shell must stay put).
    await page.getByRole("button", { name: /^zerobounce — /i }).click();
    await expect(page.getByTestId("provider-key-zerobounce")).toBeVisible();

    const layout = await page.evaluate(() => {
      const main = document.querySelector("main")!;
      return {
        documentHeight: document.scrollingElement!.scrollHeight,
        viewportHeight: window.innerHeight,
        mainOverflows: main.scrollHeight > main.clientHeight,
      };
    });
    // The page is long enough to scroll …
    expect(layout.mainOverflows).toBe(true);
    // … but only <main> does: the document never grows past the viewport.
    expect(layout.documentHeight).toBeLessThanOrEqual(layout.viewportHeight);

    // Scrolling to the last card keeps the shell in place.
    await page.getByTestId("provider-key-zerobounce").scrollIntoViewIfNeeded();
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
    const banner = await page.getByRole("banner").boundingBox();
    expect(banner?.y).toBe(0);
  });
}
