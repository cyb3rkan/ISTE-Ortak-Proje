import { expect, test } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";

import { batchAnswer, completionSummary, json, mockBatch, row } from "./completion-fixtures";
import { installApiMock } from "./mock";

/**
 * Every state of the provider completion UI on a fake clock with a mocked
 * API (no real provider). Each test checks the screen; with SHOTS_DIR set it
 * also saves a screenshot of it.
 */
const SHOTS_DIR = process.env.SHOTS_DIR;
const DESKTOP = { width: 1280, height: 900 };
const PHONE = { width: 375, height: 800 };

const PENDING = ["45.33.32.1", "45.33.32.2", "45.33.32.3", "45.33.32.4", "45.33.32.5", "45.33.32.6", "45.33.32.7", "45.33.32.8"];
const HIGH = "203.0.113.9";
const FAILED = "45.33.32.10";

/** The batch: eight IOCs waiting for VirusTotal, one failed, one already high. */
function mixedBatch() {
  return batchAnswer([row(HIGH, "high"), ...PENDING.map((ip) => row(ip, "pending")), row(FAILED, "failed")]);
}

async function shot(page: Page, name: string, top?: Locator) {
  if (!SHOTS_DIR) return;
  if (top) await top.evaluate((el) => el.scrollIntoView({ block: "start" }));
  await page.screenshot({ path: `${SHOTS_DIR}/${name}.png` });
}

async function start(page: Page, iocs: string[]) {
  await page.clock.install({ time: new Date("2026-12-26T09:00:00Z") });
  await page.goto("/analyze/batch");
  await page.getByRole("textbox").fill(iocs.join("\n"));
  await page.getByTestId("batch-submit").click();
  const progress = page.getByTestId("completion-progress");
  await expect(progress).toBeVisible();
  return progress;
}

const ALL = [HIGH, ...PENDING, FAILED];

/**
 * Waits for the bar's width transition to end, then checks it: the
 * completed part fills `done` of the track (1 = all of it).
 */
async function expectBarSettled(page: Page, done: number) {
  const bar = page.getByTestId("completion-progress").getByRole("progressbar");
  await expect
    .poll(() =>
      bar.evaluate((track) => {
        const fill = track.querySelector<HTMLElement>("[data-part='done']")!;
        const running = fill.getAnimations().length;
        return { running, ratio: Math.round((fill.getBoundingClientRect().width / track.getBoundingClientRect().width) * 1000) / 1000 };
      }),
    )
    .toEqual({ running: 0, ratio: done });
}

test.describe("desktop", () => {
  test.use({ viewport: DESKTOP });

  test("tamamlama sürerken", async ({ page }) => {
    await mockBatch(page, mixedBatch());
    const progress = await start(page, ALL);
    await page.clock.runFor(20_000);
    await expect(progress).toContainText("5 / 10 tamamlandı");
    await expect(progress).toContainText("Kalan süre");
    await expect(progress.getByRole("button", { name: "Durdur" })).toBeVisible();
    await page.clock.runFor(7_000);
    await shot(page, "desktop-1-tamamlama-suruyor", progress);
  });

  test("durdurulmuş", async ({ page }) => {
    await mockBatch(page, mixedBatch());
    const progress = await start(page, ALL);
    await page.clock.runFor(20_000);
    await progress.getByRole("button", { name: "Durdur" }).click();
    await expect(progress).toContainText("Tamamlama durduruldu");
    await expect(progress.getByRole("button", { name: "Devam et" })).toBeVisible();
    await shot(page, "desktop-2-durduruldu", progress);
  });

  test("günlük kota dolmuş", async ({ page }) => {
    const daily = ["45.33.32.1", "45.33.32.2", "45.33.32.3"];
    await mockBatch(
      page,
      batchAnswer([row(HIGH, "high"), ...daily.map((ip) => row(ip, "daily"))], {
        daily_quota: daily.length,
        retry_after_seconds: 3600,
        estimated_seconds: null,
      }),
    );
    const progress = await start(page, [HIGH, ...daily]);
    await expect(progress).toContainText("günlük kota dolmuş olabilir");
    await expect(progress).not.toContainText("Kalan süre");
    await expect(progress.getByRole("button", { name: "Durdur" })).toBeVisible();
    await shot(page, "desktop-3-gunluk-kota", progress);
  });

  test("sırada bekliyor", async ({ page }) => {
    const rowless = ["45.33.32.20", "45.33.32.21"];
    const queuedRow = "45.33.32.1";
    await mockBatch(
      page,
      batchAnswer(
        [row(HIGH, "high"), ...PENDING.slice(0, 4).map((ip) => row(ip, "pending"))],
        {},
        rowless.map((ioc) => ({ ioc, error_type: "busy", message: "Bu IOC başka bir istekte sorgulanıyor." })),
      ),
      (body) => {
        const busy = body.iocs.filter((ioc) => ioc === queuedRow || rowless.includes(ioc));
        return {
          results: body.iocs.filter((ioc) => !busy.includes(ioc)).map((ioc) => row(ioc, "done")),
          errors: busy.map((ioc) => ({ ioc, error_type: "busy", message: "Bu IOC başka bir istekte sorgulanıyor." })),
          summary: { completion: completionSummary({ pending: busy.length }) },
        };
      },
    );
    const progress = await start(page, [HIGH, ...PENDING.slice(0, 4), ...rowless]);
    await page.clock.runFor(20_000);
    await expect(page.getByRole("row").filter({ hasText: queuedRow }).getByText("sırada bekliyor")).toBeVisible();
    const queued = page.getByTestId("queued-list");
    await expect(queued).toContainText("Sırada bekleyenler (2)");
    await expect(page.getByText(/Başarısız kayıtlar/)).toHaveCount(0);
    await expect(progress).toContainText("sırada bekliyor");
    await shot(page, "desktop-4-sirada-bekliyor", progress);
  });

  test("hepsi tamamlanmış", async ({ page }) => {
    await mockBatch(page, batchAnswer([row(HIGH, "high"), ...PENDING.map((ip) => row(ip, "pending"))]));
    const progress = await start(page, [HIGH, ...PENDING]);
    await page.clock.runFor(20_000);
    await page.clock.runFor(20_000);
    await expect(progress).toContainText("9 / 9 tamamlandı");
    await expect(progress).toContainText("Tüm eksik sonuçlar tamamlandı");
    await expect(page.getByText("VirusTotal bekleniyor")).toHaveCount(0);
    await expectBarSettled(page, 1);
    await shot(page, "desktop-5-hepsi-tamamlandi", progress);
  });

  test("normal kullanıcı: VirusTotal bekleyen tekli sonuç", async ({ page }) => {
    await page.clock.install({ time: new Date("2026-12-26T09:00:00Z") });
    await installApiMock(page, { authed: true, role: "user" });
    await page.route("**/api/v1/enrich", (route) => json(route, row("198.51.100.7", "pending", "everyday")));
    await page.goto("/analyze");
    await page.getByTestId("enrich-ioc").fill("198.51.100.7");
    await page.getByTestId("enrich-submit").click();
    const notice = page.getByTestId("completion-notice");
    await expect(notice).toContainText("VirusTotal bekleniyor");
    await expect(page.getByTestId("everyday-report")).toBeVisible();
    await expect(page.getByTestId("verdict-hero")).not.toContainText("Düşük risk");
    await expect(notice.getByRole("button", { name: /Eksikleri tamamla/ })).toBeDisabled();
    await page.clock.runFor(8_000);
    await shot(page, "desktop-6-tekli-virustotal-bekleniyor");
  });
});

test.describe("phone", () => {
  test.use({ viewport: PHONE });

  test("tamamlama sürerken ve sonuç tablosu", async ({ page }) => {
    await mockBatch(page, mixedBatch());
    const progress = await start(page, ALL);
    await page.clock.runFor(20_000);
    await expect(progress).toContainText("5 / 10 tamamlandı");
    await page.clock.runFor(7_000);
    await shot(page, "phone-1-tamamlama-suruyor", progress);

    // Short labels for the eye; the full text stays for screen readers.
    const rows = page.getByRole("row");
    await expect(rows.filter({ hasText: "45.33.32.8" }).getByText("VT bekliyor")).toBeVisible();
    await expect(rows.filter({ hasText: FAILED }).getByText("VT eksik")).toBeVisible();
    await expect(rows.filter({ hasText: "45.33.32.8" }).getByText("VirusTotal bekleniyor")).toHaveClass(/sr-only/);
    await expect(page.getByRole("row", { name: /45\.33\.32\.8.*VirusTotal bekleniyor/ })).toHaveCount(1);
    await expect(page.getByRole("row", { name: /VT bekliyor/ })).toHaveCount(0);
    await expect(page.getByRole("row", { name: new RegExp(`${FAILED.replace(/\./g, "\\.")}.*VirusTotal tamamlanamadı`) })).toHaveCount(1);

    // The whole table fits at 375 px: nothing to scroll sideways, every
    // column inside the viewport.
    const table = page.getByRole("table");
    const fit = await table.evaluate((el) => {
      const box = el.parentElement!;
      const cells = [...el.querySelectorAll("th, td")].filter((c) => (c as HTMLElement).offsetParent !== null);
      return {
        overflow: box.scrollWidth - box.clientWidth,
        pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
        rightmost: Math.max(...cells.map((c) => c.getBoundingClientRect().right)),
      };
    });
    expect(fit.overflow).toBeLessThanOrEqual(0);
    expect(fit.pageOverflow).toBeLessThanOrEqual(0);
    expect(fit.rightmost).toBeLessThanOrEqual(PHONE.width);
    for (const name of ["45.33.32.8 için detaylı raporu göster", `${FAILED} için detaylı raporu göster`]) {
      const button = page.getByRole("button", { name });
      await button.scrollIntoViewIfNeeded();
      await expect(button).toBeInViewport({ ratio: 1 });
    }
    await shot(page, "phone-2-sonuc-tablosu", page.getByText("Toplu Sonuçlar"));
  });
});
