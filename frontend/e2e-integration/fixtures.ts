import { expect, test as base, type BrowserContext } from "@playwright/test";

/**
 * Every integration spec takes `test` from here, never from "@playwright/test"
 * (tests/integration-fixtures.test.ts checks it).
 *
 * The test server is real, and its quota refresh endpoint
 * (`POST /me/provider-usage/{provider}/refresh`) would ask the real VirusTotal
 * or ZeroBounce. It is answered here for the whole suite; a refresh that still
 * reaches the server fails the test.
 */
const REFRESH = /\/api\/v1\/me\/provider-usage\/([a-z]+)\/refresh$/;
const MARK = "x-e2e-intercepted";

async function guard(context: BrowserContext, leaks: string[]): Promise<void> {
  await context.route(REFRESH, async (route) => {
    const request = route.request();
    const provider = REFRESH.exec(new URL(request.url()).pathname)?.[1] ?? "";
    const credits = provider === "zerobounce";
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      headers: {
        [MARK]: "1",
        "access-control-allow-origin": (await request.headerValue("origin")) ?? "*",
        "access-control-allow-credentials": "true",
        "access-control-expose-headers": MARK,
      },
      body: JSON.stringify({
        provider, name: credits ? "ZeroBounce" : "VirusTotal", key_configured: true,
        used: credits ? null : 42, limit: credits ? null : 500, remaining: credits ? 87 : 458,
        period: credits ? "credits" : "day", resets_at: null, source: "provider",
        measured_at: "2026-12-30T08:00:00Z", requests_today: 1, refreshed: true, next_refresh_at: null,
      }),
    });
  });
  context.on("response", (response) => {
    const request = response.request();
    if (request.method() !== "POST" || !REFRESH.test(new URL(request.url()).pathname)) return;
    if (!response.headers()[MARK]) leaks.push(request.url());
  });
}

export const test = base.extend<{ quotaGuard: void }>({
  quotaGuard: [
    async ({ browser, context }, use) => {
      const leaks: string[] = [];
      await guard(context, leaks);
      // Contexts a test opens itself get the same guard.
      const open = browser.newContext.bind(browser);
      browser.newContext = async (options) => {
        const extra = await open(options);
        await guard(extra, leaks);
        return extra;
      };
      await use();
      browser.newContext = open;
      expect(leaks, "quota refresh requests that reached the server").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };
export type { BrowserContext, Page } from "@playwright/test";
