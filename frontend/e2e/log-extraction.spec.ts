import { expect, test } from "@playwright/test";

import { installApiMock } from "./mock";

/**
 * Pasting firewall logs into the batch form, on desktop and phone. Nothing is
 * submitted. With SHOTS_DIR set the screen is saved before and after.
 */
const SHOTS_DIR = process.env.SHOTS_DIR;
const SCREENS = [
  { name: "masaustu", viewport: { width: 1280, height: 900 } },
  { name: "telefon", viewport: { width: 375, height: 800 } },
];

const LOG = [
  'date=2026-12-28 devname="FGT.HQ" srcip=192.168.10.25 srcport=51544 dstip=185.220.101.47 dstport=443 url=https://a.example.com/x?id=1&b=2',
  "%ASA-6-302013: Built inbound TCP connection 9 for outside:45.155.205.233/51544 to inside:10.1.1.5/22",
  "filterlog: 5,,,1000,igb0,match,block,in,4,0x0,,52,1301,0,DF,6,tcp,60,91.92.240.7,127.0.0.1,51544,22,0",
  "Ek: report.pdf, adres: hxxps[://]bad[.]example[.]net/giris, [2001:4860:4860::8888]:443",
].join("\n");

for (const { name, viewport } of SCREENS) {
  test(`log text becomes an IOC list (${name})`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await installApiMock(page, { authed: true });
    await page.goto("/analyze/batch");
    const box = page.locator("#batch-input");
    const shot = async (step: string) => {
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
      if (!SHOTS_DIR) return;
      // Only <main> scrolls: grow the window until all of it fits, then restore it.
      const hidden = await page.evaluate(() => {
        const main = document.querySelector("main")!;
        main.scrollTo(0, 0);
        return main.scrollHeight - main.clientHeight;
      });
      await page.setViewportSize({ width: viewport.width, height: viewport.height + Math.max(0, hidden) });
      await page.screenshot({ path: `${SHOTS_DIR}/log-${step}-${name}.png` });
      await page.setViewportSize(viewport);
    };

    await box.fill(LOG);
    await shot("once");
    await page.getByRole("button", { name: "Metinden IOC çıkar" }).click();
    await expect(box).toHaveValue([
      "185.220.101.47", "https://a.example.com/x?id=1&b=2", "45.155.205.233", "91.92.240.7",
      "https://bad.example.net/giris", "2001:4860:4860::8888",
    ].join("\n"));
    await expect(page.getByTestId("batch-file-status")).toContainText("6 IOC çıkarıldı. 3 iç ağ veya ayrılmış adres atlandı");
    await shot("sonra");
  });
}

test("pasting a 1 MB log does not freeze the page", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await installApiMock(page, { authed: true });
  await page.goto("/analyze/batch");
  const box = page.locator("#batch-input");
  const line = "date=2026-12-28 srcip=10.0.0.5 dstip=8.8.8.8 action=deny service=HTTPS\n";
  await box.focus();
  await page.evaluate((text) => navigator.clipboard.writeText(text), line.repeat(14_000));
  // A real paste: fill() uses an editing command that is slow in any text box.
  const start = Date.now();
  await page.keyboard.press("Control+V");
  await expect(page.getByTestId("batch-preview-more")).toBeVisible();
  await page.getByRole("button", { name: "Metinden IOC çıkar" }).click();
  await expect(box).toHaveValue("8.8.8.8");
  expect(Date.now() - start).toBeLessThan(10_000);
});
