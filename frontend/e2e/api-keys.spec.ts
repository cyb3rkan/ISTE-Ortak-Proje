import { expect, test, type Page, type Route } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * API Key'lerim: kaydetme key'i önce provider'da dener. Bütün API taklittir ve
 * durumludur; hiçbir provider'a veya gerçek backend'e istek gitmez.
 * `API_KEY_SHOTS=<klasör>` ekran görüntülerini oraya yazar.
 */
const SHOTS = process.env.API_KEY_SHOTS;
const RAW_KEY = "ornek-key-0123456789-abcdef";
const NAMES = {
  virustotal: "VirusTotal", abuseipdb: "AbuseIPDB", shodan: "Shodan",
  otx: "AlienVault OTX", crowdsec: "CrowdSec", zerobounce: "ZeroBounce",
} as const;
type Provider = keyof typeof NAMES;

interface Mock {
  status: Record<Provider, string>;
  posts: string[];
  lists: number;
  /** Refusal of the next saves: [problem code, HTTP status]. */
  refuse: [string, number] | null;
  /** Saves wait here until it is resolved. */
  gate: Promise<void> | null;
}

async function open(page: Page, provider: Provider, status: Partial<Mock["status"]> = {}): Promise<Mock> {
  const mock: Mock = {
    status: { virustotal: "verified", abuseipdb: "not_configured", shodan: "not_configured", otx: "not_configured", crowdsec: "not_configured", zerobounce: "not_configured", ...status },
    posts: [], lists: 0, refuse: null, gate: null,
  };
  const view = (id: Provider) => ({
    provider: id, name: NAMES[id], status: mock.status[id],
    last4: mock.status[id] === "not_configured" ? null : "a1b2",
    updated_at: null, checked_at: null, server_key_configured: false,
  });
  const json = (route: Route, body: unknown, code = 200, type = "application/json") =>
    route.fulfill({ status: code, contentType: type, body: JSON.stringify(body) });

  await installApiMock(page, { authed: true, role: "user" });
  await page.route("**/api/v1/me/provider-keys**", (route) => {
    mock.lists += 1;
    return json(route, { encryption_configured: true, keys: (Object.keys(NAMES) as Provider[]).map(view) });
  });
  await page.route("**/api/v1/me/provider-keys/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    mock.posts.push(path);
    if (mock.gate) await mock.gate;
    if (mock.refuse) {
      const [code, http] = mock.refuse;
      return json(route, {
        type: `https://errors.ioc-enricher.local/${code}`, title: code, status: http, detail: "ham sunucu metni",
        ...(http === 429 ? { retry_after_seconds: 40 } : {}),
      }, http, "application/problem+json");
    }
    const id = path.split("/provider-keys/")[1].split("/")[0] as Provider;
    mock.status[id] = "verified";
    return json(route, view(id));
  });
  await page.goto(`/settings/api-keys#provider-${provider}`);
  await expect(page.getByTestId(`provider-key-${provider}`)).toBeFocused();
  return mock;
}

const card = (page: Page, provider: Provider) => page.getByTestId(`provider-key-${provider}`);

async function settle(page: Page, name: string) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  if (!SHOTS) return;
  // Only <main> scrolls: grow the window until all of it fits, then restore it.
  const size = page.viewportSize()!;
  const { hidden, top } = await page.evaluate(() => {
    const main = document.querySelector("main")!;
    const top = main.scrollTop;
    main.scrollTo(0, 0);
    return { hidden: main.scrollHeight - main.clientHeight, top };
  });
  await page.setViewportSize({ width: size.width, height: size.height + Math.max(0, hidden) });
  await page.screenshot({ path: `${SHOTS}/${name}.png` });
  await page.setViewportSize(size);
  await page.evaluate((y) => document.querySelector("main")!.scrollTo(0, y), top);
}

for (const screen of [
  { name: "masaustu", viewport: { width: 1280, height: 900 } },
  { name: "telefon-390", viewport: { width: 390, height: 844 } },
]) {
  test.describe(screen.name, () => {
    test.use({ viewport: screen.viewport });

    test("doğrulama sürerken bekletir, çift tıklama tek istek gönderir, sonra kaydeder", async ({ page }) => {
      const mock = await open(page, "shodan");
      const shodan = card(page, "shodan");
      let release = () => {};
      mock.gate = new Promise((resolve) => { release = resolve; });
      await shodan.getByLabel("API key", { exact: true }).fill(RAW_KEY);
      await settle(page, `1-key-yazildi-${screen.name}`);
      await shodan.getByRole("button", { name: "Kaydet ve doğrula" }).dblclick();

      await expect(shodan.getByRole("button", { name: "Doğrulanıyor…" })).toBeVisible();
      await expect(shodan.getByRole("status")).toContainText("En fazla 15 saniye sürer");
      await expect(shodan.getByRole("status")).toBeInViewport();
      await settle(page, `2-dogrulaniyor-${screen.name}`);
      release();

      await expect(shodan.getByRole("status")).toContainText("Artık analizlerinizde bu key kullanılıyor");
      await expect(shodan.getByRole("status")).toBeInViewport();
      await expect(shodan.getByTestId("provider-key-status")).toHaveText("Doğrulandı");
      await expect(shodan.getByLabel(/Yeni API key/)).toHaveValue("");
      expect(mock.posts).toEqual(["/api/v1/me/provider-keys/shodan"]);
      await settle(page, `3-dogrulandi-${screen.name}`);
    });

    test("reddedilen key kaydedilmez, eski key kullanılmaya devam eder", async ({ page }) => {
      const mock = await open(page, "virustotal");
      mock.refuse = ["provider-key-invalid", 422];
      const vt = card(page, "virustotal");
      await vt.getByLabel(/Yeni API key/).fill(RAW_KEY);
      await vt.getByRole("button", { name: "Kaydet ve doğrula" }).click();
      await expect(vt.getByRole("alert")).toContainText("Key kaydedilmedi.");
      await expect(vt.getByRole("alert")).toContainText("Eski key'iniz kullanılmaya devam ediyor");
      await expect(vt.getByRole("alert")).toBeInViewport();
      await expect(vt.getByLabel(/Yeni API key/)).toHaveValue("");
      await expect(vt.getByTestId("provider-key-status")).toHaveText("Doğrulandı");
      await settle(page, `4-gecersiz-eski-key-${screen.name}`);
    });

    test("geçici hatada key alanda kalır ve yeniden denenebilir", async ({ page }) => {
      const mock = await open(page, "shodan");
      mock.refuse = ["provider-unreachable", 503];
      const shodan = card(page, "shodan");
      await shodan.getByLabel("API key", { exact: true }).fill(RAW_KEY);
      await shodan.getByRole("button", { name: "Kaydet ve doğrula" }).click();
      await expect(shodan.getByRole("alert")).toContainText("Shodan yanıt vermedi");
      await expect(shodan.getByLabel("API key", { exact: true })).toHaveValue(RAW_KEY);
      await settle(page, `5-ulasilamadi-${screen.name}`);
      const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, document.cookie]));
      expect(stored).not.toContain(RAW_KEY);

      mock.refuse = null;
      await shodan.getByRole("button", { name: "Kaydet ve doğrula" }).click();
      await expect(shodan.getByTestId("provider-key-status")).toHaveText("Doğrulandı");
      await expect(shodan.getByRole("alert")).toHaveCount(0);
    });

    test("durum rozetleri Türkçe", async ({ page }) => {
      await open(page, "otx", { otx: "invalid", abuseipdb: "permission_denied", shodan: "rate_limited" });
      const nav = page.getByRole("navigation", { name: "Provider key'leri" });
      await expect(nav).toContainText("Geçersiz key");
      await expect(nav).toContainText("Yetki yetersiz");
      await expect(nav).toContainText("Limit dolu");
      await expect(card(page, "otx").getByTestId("key-issue")).toContainText("HTTP 403");
      await settle(page, `6-rozetler-otx-${screen.name}`);
    });
  });
}

for (const [code, status, text] of [
  ["provider-key-permission-denied", 422, "yetkisi bu sorgu için yetmiyor"],
  ["provider-key-in-use", 409, "başka bir hesapta kayıtlı"],
  ["provider-key-rate-limited", 503, "sorgu limitinin dolduğunu"],
  ["provider-error", 502, "beklenmeyen bir yanıt verdi"],
  ["provider-key-check-busy", 503, "Sunucu şu anda yoğun"],
  ["rate-limit", 429, "40 saniye sonra"],
] as const) {
  test(`hata metni: ${code}`, async ({ page }) => {
    const mock = await open(page, "shodan");
    mock.refuse = [code, status];
    const shodan = card(page, "shodan");
    await shodan.getByLabel("API key", { exact: true }).fill(RAW_KEY);
    await shodan.getByRole("button", { name: "Kaydet ve doğrula" }).click();
    await expect(shodan.getByRole("alert")).toContainText("Key kaydedilmedi.");
    await expect(shodan.getByRole("alert")).toContainText(text);
    await expect(shodan.getByRole("alert")).not.toContainText("ham sunucu metni");
  });
}

test("provider-key-changed listeyi yeniler", async ({ page }) => {
  const mock = await open(page, "virustotal");
  const before = mock.lists;
  mock.refuse = ["provider-key-changed", 409];
  mock.status.virustotal = "not_configured";
  const vt = card(page, "virustotal");
  await vt.getByLabel(/Yeni API key/).fill(RAW_KEY);
  await vt.getByRole("button", { name: "Kaydet ve doğrula" }).click();
  await expect(vt.getByRole("alert")).toContainText("Liste yenilendi");
  await expect(vt.getByTestId("provider-key-status")).toHaveText("Key eklenmemiş");
  await expect(vt.getByLabel("API key", { exact: true })).toHaveValue(RAW_KEY);
  expect(mock.lists).toBe(before + 1);
});

test("klavye: Enter ile dener, odak kaybolmaz, geçici hatadan sonra Enter yeniden dener", async ({ page }) => {
  const mock = await open(page, "shodan");
  const shodan = card(page, "shodan");
  const input = shodan.getByLabel("API key", { exact: true });
  let release = () => {};
  mock.gate = new Promise((resolve) => { release = resolve; });
  mock.refuse = ["provider-error", 502];
  await input.focus();
  await page.keyboard.type(RAW_KEY);
  await page.keyboard.press("Tab");
  const submit = shodan.locator("button[type=submit]");
  await expect(submit).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(submit).toHaveText("Doğrulanıyor…");
  await page.keyboard.press("Enter");
  await page.keyboard.press("Space");
  await expect(submit).toBeFocused();
  expect(mock.posts).toHaveLength(1);
  release();
  await expect(shodan.getByRole("alert")).toBeVisible();
  await expect(submit).toBeFocused();

  mock.refuse = ["provider-key-invalid", 422];
  await page.keyboard.press("Enter");
  await expect(input).toHaveValue("");
  await expect(input).toBeFocused();

  mock.refuse = null;
  await page.keyboard.type(RAW_KEY);
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(shodan.getByTestId("provider-key-status")).toHaveText("Doğrulandı");
  await expect(shodan).toBeFocused();
  expect(mock.posts).toHaveLength(3);
});
