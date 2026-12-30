import { readFile } from "node:fs/promises";

import { expect, test, type Page } from "@playwright/test";

import { installAdminApi as install, noOverflow, shot, type Level } from "./adminMock";

/**
 * Yönetici panelinin iki seviyesi: Sistem Yöneticisi ve Yönetici. Bütün API
 * taklittir (adminMock.ts). Menüler, yasak adresler ve Sistem Yöneticisinin
 * hesap sayfaları: admin-separation.spec.ts.
 */
const SHOTS = process.env.ADMIN_SHOTS;
const MESSAGE = "Bugün 22:00'de <b>bakım</b> var.\nYaklaşık 30 dakika sürecek.";

// `own`: her seviyenin kendi yönettiği bir hesap.
const LEVELS: ReadonlyArray<{ level: Level; label: string; own: { id: number; name: string } }> = [
  { level: "system", label: "Sistem Yöneticisi", own: { id: 4, name: "soc.admin" } },
  { level: "manager", label: "Yönetici", own: { id: 19, name: "zeynep.b" } },
];

const panelOf = (page: Page) => page.getByTestId("admin-user-panel");

for (const { level, label, own } of LEVELS) {
  test.describe(`${label} — masaüstü`, () => {
    test.use({ viewport: { width: 1440, height: 900 }, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

    test("etiketler aynı, menü seviyeye göre; klavyeyle gezilir", async ({ page }) => {
      await install(page, level);
      await page.goto("/");
      await expect(page.getByTestId("admin-level")).toHaveText(label);
      await expect(page.getByTestId("session-role")).toHaveText(label);
      await expect(page.getByRole("tab")).toHaveCount(0);
      if (level === "manager") await expect(page.getByTestId("admin-recent").getByRole("listitem").first()).toBeVisible();
      else await expect(page.getByTestId("system-summary")).toBeVisible();

      const nav = page.getByRole("navigation", { name: "Primary" });
      await nav.getByRole("link").first().focus();
      await page.keyboard.press("Tab");
      const second = nav.getByRole("link", { name: level === "system" ? "Yöneticiler" : "Kullanıcılar" });
      await expect(second).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(page).toHaveURL(level === "system" ? /\/admin\/managers$/ : /\/admin\/users$/);
      await expect(second).toHaveAttribute("aria-current", "page");
    });

    test("kullanıcı detayı: klavyeyle MFA sıfırlama, sebepli pasifleştirme", async ({ page }) => {
      const mock = await install(page, level);
      await page.goto(`/admin/users?tab=users&user=${own.id}`);
      const panel = panelOf(page);
      await expect(panel.getByRole("button", { name: "Hesabı sil" })).toHaveCount(level === "system" ? 1 : 0);
      await expect(panel.getByRole("radio")).toHaveCount(2);

      const reset = panel.getByRole("button", { name: "MFA'yı sıfırla" });
      await reset.focus();
      await page.keyboard.press("Enter");
      await expect(panel.getByRole("button", { name: "Vazgeç" })).toBeFocused();
      await page.keyboard.press("Escape");
      await expect(panel).toBeVisible();
      await expect(reset).toBeFocused();
      await page.keyboard.press("Enter");
      await page.keyboard.press("Tab");
      await page.keyboard.press("Enter");
      await expect(panel.getByText("Hesap sahibine e-posta gönderilemedi, kendiniz haber verin.")).toBeVisible();
      await expect(panel.getByRole("status").filter({ hasText: "sıfırlandı" })).toBeFocused();
      await expect(reset).toBeDisabled();
      await shot(page, `${level}-2-kullanici-detayi`);

      await panel.getByRole("button", { name: "Hesabı pasifleştir" }).click();
      await panel.getByLabel("Sebep (isteğe bağlı)").fill("x".repeat(130));
      await panel.getByRole("button", { name: "Evet, pasifleştir" }).click();
      await expect(page.getByTestId("admin-users-notice")).toHaveText(`${own.name}: hesap pasifleştirildi.`);
      const sent = mock.requests.find((r) => r.path === `/admin/users/${own.id}/status`)!;
      expect(sent.body).toEqual({ is_active: false, reason: "x".repeat(120) });
      await expect(panel.getByRole("button", { name: "Parola sıfırlama e-postası gönder" })).toBeDisabled();
      await expect(panel.getByText("Hesap pasif; önce etkinleştirin.")).toBeVisible();
    });

    test("denetim kaydı: yeni etiketler ve seviyeye göre CSV", async ({ page }) => {
      const mock = await install(page, level);
      await page.goto("/admin/users?tab=audit");
      const log = page.getByTestId("audit-log");
      await expect(log).toContainText("Etkin → Pasif · Sebep: Uzun süredir kullanılmıyor");
      const button = log.getByRole("button", { name: "CSV indir" });
      if (level === "manager") {
        await expect(button).toHaveCount(0);
        await shot(page, `${level}-5-denetim-kaydi`);
        return;
      }
      await log.getByRole("button", { name: "Sistem ve duyuru" }).click();
      await expect(log.getByTestId("audit-entry")).toHaveCount(3);
      const downloading = page.waitForEvent("download");
      await button.click();
      const download = await downloading;
      expect(download.suggestedFilename()).toBe("denetim-kaydi-2026-12-29.csv");
      expect((await readFile(await download.path())).subarray(0, 5).toString("hex")).toBe("efbbbf6964"); // BOM + "id"
      await expect(log.getByRole("status")).toContainText("Dosyada yalnızca en yeni kayıtlar var");
      expect(mock.requests.find((r) => r.path === "/admin/audit/export")!.query.getAll("action")).toContain("cache-clear");
      await shot(page, `${level}-5-denetim-kaydi`);
    });

    test("mfa-required: panel verisi yerine kurulum bağlantısı", async ({ page }) => {
      const mock = await install(page, level);
      mock.refuse = "mfa-required";
      await page.goto("/admin/users");
      await expect(page.getByTestId("admin-mfa-required")).toBeVisible();
      await expect(page.getByTestId("admin-users-search")).toHaveCount(0);
    });
  });

  test.describe(`${label} — telefon (390 px)`, () => {
    test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

    test("sayfalar, detay ve bant taşmaz", async ({ page }) => {
      const mock = await install(page, level);
      mock.announcement = { message: `${MESSAGE} ${"uzunkelime".repeat(12)}`, level: "warning", expires_at: null, updated_at: "2026-12-29T08:00:00Z" };
      const pages: Array<[string, string]> =
        level === "system"
          ? [["/", "sistem"], ["/admin/managers", "yoneticiler"], ["/admin/accounts", "hesaplar"], ["/admin/audit", "denetim-kaydi"]]
          : [["/", "genel-bakis"], ["/admin/users", "kullanicilar"], ["/announcements", "duyurular"], ["/admin/audit", "denetim-kaydi"]];
      for (const [path, name] of pages) {
        await page.goto(path);
        await expect(page.getByTestId("announcement-banner")).toBeVisible();
        await expect(page.getByTestId("session-role-mobile")).toHaveText(label);
        await expect(page.getByTestId("admin-level")).toBeVisible();
        await expect(page.getByText(/yükleniyor…/)).toHaveCount(0);
        await noOverflow(page);
        await shot(page, `${level}-telefon-${name}`);
      }
      await page.goto(`/admin/users?tab=users&user=${own.id}`);
      const sheet = page.getByRole("dialog", { name: own.name });
      await sheet.getByRole("button", { name: "Oturumları kapat" }).click();
      await sheet.getByRole("button", { name: "Evet, oturumları kapat" }).click();
      await expect(sheet.getByText(`${own.name} hesabının bütün oturumları kapatıldı; yeniden giriş yapabilir.`)).toBeVisible();
      await noOverflow(page);
      await shot(page, `${level}-telefon-kullanici-detayi`);
      if (SHOTS) {
        // The sheet scrolls inside itself; a full-page picture shows only its top.
        await sheet.getByRole("button", { name: "MFA'yı sıfırla" }).scrollIntoViewIfNeeded();
        await shot(page, `${level}-telefon-kullanici-islemleri`);
      }
    });
  });
}

test.describe("yalnızca bir seviye", () => {
  test.use({ viewport: { width: 1440, height: 900 }, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

  test("Yönetici, duyuru: yayınla, bant, kapat, yeniden yayınla, kaldır", async ({ page }) => {
    const mock = await install(page, "manager");
    await page.goto("/admin/users?tab=announcement");
    await page.getByLabel("Duyuru metni").fill(MESSAGE);
    await page.getByRole("radio", { name: "Uyarı" }).check();
    await expect(page.getByTestId("announcement-preview")).toContainText("<b>bakım</b>");
    await shot(page, "manager-3-duyuru-onizleme");
    await page.getByRole("button", { name: "Yayınla" }).click();
    const banner = page.getByTestId("announcement-banner");
    await expect(banner).toContainText("<b>bakım</b>");
    await expect(banner.locator("b")).toHaveCount(0);
    await shot(page, "manager-4-ust-bant");

    await banner.getByRole("button", { name: "Duyuruyu kapat" }).click();
    await expect(banner).toHaveCount(0);
    const stored = await page.evaluate(() => Object.entries(localStorage).filter(([k]) => k.includes("announcement")));
    expect(stored.map(([, v]) => v)).toEqual(["2026-12-29T09:00:00Z"]);
    await page.goto("/admin/users");
    await expect(page.getByTestId("admin-user-mert.e")).toBeVisible();
    await expect(banner).toHaveCount(0);

    mock.announcement = { ...mock.announcement!, updated_at: "2026-12-29T10:00:00Z" };
    await page.goto("/admin/users?tab=announcement");
    await expect(banner).toBeVisible();
    await page.getByRole("button", { name: "Duyuruyu kaldır" }).click();
    await page.getByRole("button", { name: "Evet, kaldır" }).click();
    await expect(page.getByText("Duyuru kaldırıldı.")).toBeVisible();
    await expect(banner).toHaveCount(0);
    await expect(page.getByText("Yayından kaldırıldı")).toBeVisible();
  });

  test("Sistem Yöneticisi: özet, kaydı kapatıp açma", async ({ page }) => {
    await install(page, "system");
    await page.goto("/admin/users?tab=system");
    await expect(page.getByTestId("system-summary")).toContainText("1 gün 2 saat");
    const card = page.getByTestId("system-registration");
    await shot(page, "system-6-sistem");
    await card.getByRole("button", { name: "Yeni kayıtları kapat" }).click();
    await card.getByRole("button", { name: "Evet, kapat" }).click();
    await expect(card.getByRole("status")).toHaveText("Yeni kayıtlar kapatıldı.");
    await expect(card.getByRole("button", { name: "Yeni kayıtları aç" })).toBeEnabled();
  });

  test("Yönetici ?tab=system: Genel bakış, sistem isteği yok", async ({ page }) => {
    const mock = await install(page, "manager");
    await page.goto("/admin/users?tab=system");
    await expect(page.getByTestId("admin-tiles")).toBeVisible();
    await expect(page).toHaveURL(/:\d+\/$/);
    expect(mock.requests.some((r) => r.path === "/admin/system")).toBe(false);
  });

  test("sunucu seviyeyi reddederse (403) neden yazar", async ({ page }) => {
    const mock = await install(page, "system");
    await page.goto("/admin/users?tab=audit");
    await expect(page.getByRole("button", { name: "CSV indir" })).toBeEnabled();
    mock.refuse = "system-admin-required";
    await page.getByRole("button", { name: "CSV indir" }).click();
    await expect(page.getByTestId("audit-log").getByRole("alert")).toHaveText("Bu işlemi yalnızca Sistem Yöneticisi yapabilir.");
  });
});
