import { expect, test, type Page } from "@playwright/test";

import { installAdminApi, noOverflow, shot, type AdminMock, type Level } from "./adminMock";
import { installApiMock } from "./mock";

/**
 * Dört rolün ayrı ekranları: menü, yasak adresler, eski `?tab=` adresleri,
 * Ctrl+K, 390 px, klavye ve Sistem Yöneticisinin hesap sayfaları. Bütün API
 * taklittir.
 */
interface RoleCase {
  name: string;
  role: "user" | "analyst" | Level;
  label: string;
  title: string;
  /** Heading of the home page. */
  home: string;
  menu: readonly string[];
}

const USER_MENU = ["Kontrol Paneli", "Analiz", "Toplu", "Provider'lar", "Cache", "Duyurular", "API Key'lerim", "Hesabım", "Güvenlik"];
const ROLES: readonly RoleCase[] = [
  { name: "normal", role: "user", label: "Normal Kullanıcı", title: "Threat Intelligence Konsolu", home: "Şüphelendiğin şeyi kontrol et", menu: USER_MENU },
  { name: "soc", role: "analyst", label: "SOC Ekip Üyesi", title: "Threat Intelligence Konsolu", home: "Bir göstergeyi araştırın", menu: USER_MENU },
  {
    name: "yonetici", role: "manager", label: "Yönetici", title: "Kullanıcı Yönetimi", home: "Genel bakış",
    menu: ["Genel bakış", "Kullanıcılar", "Duyurular", "Denetim kaydı", "Hesabım", "Güvenlik"],
  },
  {
    name: "sistem", role: "system", label: "Sistem Yöneticisi", title: "Sistem Yönetimi", home: "Sistem",
    menu: ["Sistem", "Yöneticiler", "Hesaplar", "Denetim kaydı", "Duyurular", "Güvenlik"],
  },
];
const LEVELS: readonly Level[] = ["manager", "system"];
const USER_PAGES = [
  "/analyze", "/analyze/batch", "/providers", "/cache", "/settings/api-keys", "/settings/api-keys/guides/virustotal",
];
const DESKTOP = { viewport: { width: 1440, height: 900 }, timezoneId: "Europe/Istanbul", locale: "tr-TR" };
const PHONE = { ...DESKTOP, viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true };
const HOME = /:\d+\/$/;

async function open(page: Page, role: RoleCase["role"]): Promise<AdminMock | null> {
  if (role === "manager" || role === "system") return installAdminApi(page, role);
  await installApiMock(page, { authed: true, role });
  return null;
}

/** The dialog is centred, its layer covers the screen, and nothing behind it can be reached. */
async function expectBlockingDialog(page: Page) {
  const { width, height } = page.viewportSize()!;
  const layer = (await page.locator("[data-modal-layer]").boundingBox())!;
  expect([layer.x, layer.y, layer.width, layer.height].map(Math.round)).toEqual([0, 0, width, height]);
  const box = (await page.locator("[data-modal-layer] [role=dialog]").boundingBox())!;
  expect(Math.abs(box.x + box.width / 2 - width / 2)).toBeLessThanOrEqual(1);
  expect(Math.abs(box.y + box.height / 2 - height / 2)).toBeLessThanOrEqual(1);
  const reachable = await page.evaluate(([w, h]) => {
    const points = [[5, 5], [w - 5, 5], [5, h - 5], [w - 5, h - 5], [w / 2, 20]];
    return points.filter(([x, y]) => !document.elementFromPoint(x, y)?.closest("[data-modal-layer]"));
  }, [width, height]);
  expect(reachable).toEqual([]);
  // A click on the dark area neither closes the dialog nor loses the focus.
  await page.mouse.click(5, 5);
  for (const key of [...Array<string>(6).fill("Tab"), ...Array<string>(6).fill("Shift+Tab")]) {
    expect(await page.evaluate(() => !!document.activeElement?.closest("[data-modal-layer]"))).toBe(true);
    await page.keyboard.press(key);
  }
}

test.describe("masaüstü", () => {
  test.use(DESKTOP);

  for (const { name, role, label, title, home, menu } of ROLES) {
    test(`${label}: menü, başlık, ana sayfa`, async ({ page }) => {
      await open(page, role);
      await page.goto("/");
      await expect(page.getByRole("navigation", { name: "Primary" }).getByRole("link")).toHaveText([...menu]);
      await expect(page.getByRole("banner").first().getByRole("heading", { level: 1 })).toHaveText(title);
      await expect(page.getByTestId("session-role")).toHaveText(label);
      await expect(page.getByText(/yükleniyor…/)).toHaveCount(0);
      const admin = role === "manager" || role === "system";
      await expect(page.locator("[data-panel]")).toHaveCount(admin ? 1 : 0);
      // The analysis entry of the user home pages.
      await expect(page.locator("main").getByRole("button", { name: /Ctrl K/ })).toHaveCount(admin ? 0 : 1);
      await expect(page.locator("main").getByRole("heading", { level: 1 })).toHaveText(home);
      await shot(page, `rol-${name}-1-ana-sayfa`);
    });
  }

  for (const level of LEVELS) {
    test(`${level}: yasak adresler ana sayfaya döner, istekleri gitmez`, async ({ page }) => {
      const requests: string[] = [];
      page.on("request", (r) => requests.push(new URL(r.url()).pathname));
      await open(page, level);
      const other = level === "manager" ? ["/admin/managers", "/admin/accounts"] : ["/settings/account"];
      for (const path of [...USER_PAGES, ...other]) {
        await page.goto(path);
        await expect(page, path).toHaveURL(HOME);
        await expect(page.getByTestId("admin-level"), path).toBeVisible();
      }
      expect(requests.filter((p) => /\/api\/v1\/(providers|cache|me\/provider-keys|enrich)/.test(p))).toEqual([]);
    });

    test(`${level}: Ctrl+K yalnızca kendi sayfalarını bulur`, async ({ page }) => {
      await open(page, level);
      await page.goto("/");
      await expect(page.getByRole("button", { name: /Ara \(Ctrl K\)/ }).first()).toHaveText(/Sayfaya git…/);
      await page.keyboard.press("Control+k");
      const search = page.getByRole("combobox", { name: "Sayfa ara" });
      await expect(search).toBeFocused();
      const menu = ROLES.find((r) => r.role === level)!.menu;
      await expect(page.getByRole("option")).toHaveCount(menu.length);
      await shot(page, `rol-${level === "manager" ? "yonetici" : "sistem"}-2-ctrl-k`);
      await search.fill("8.8.8.8");
      await expect(page.getByRole("option")).toHaveCount(0);
      await expect(page.getByText("Eşleşen bir sayfa yok.")).toBeVisible();
      await search.fill("denetim");
      await page.keyboard.press("Enter");
      await expect(page).toHaveURL(/\/admin\/audit$/);
    });
  }

  const LEGACY: ReadonlyArray<[Level, string, RegExp]> = [
    ["manager", "tab=overview", HOME],
    ["manager", "tab=users&status=pending", /\/admin\/users\?status=pending$/],
    ["manager", "tab=announcement", /\/announcements$/],
    ["manager", "tab=audit&group=mfa&page=2", /\/admin\/audit\?group=mfa&page=2$/],
    ["manager", "tab=system", HOME],
    ["system", "tab=system", HOME],
    ["system", "tab=announcement", HOME],
    ["system", "tab=users", /\/admin\/accounts$/],
    ["system", "tab=users&role=admin", /\/admin\/managers$/],
    ["system", "tab=users&user=4", /\/admin\/managers\?user=4$/],
    ["system", "tab=users&user=19", /\/admin\/accounts\?user=19$/],
    ["system", "tab=audit&group=roles", /\/admin\/audit\?group=roles$/],
  ];
  for (const level of LEVELS) {
    test(`${level}: eski ?tab= adresleri doğru sayfaya gider`, async ({ page }) => {
      await open(page, level);
      for (const [, query, target] of LEGACY.filter(([l]) => l === level)) {
        await page.goto(`/admin/users?${query}`);
        await expect(page, query).toHaveURL(target);
      }
    });
  }

  test("Sistem Yöneticisi: Yönetici yap ve görevden al, klavyeyle", async ({ page }) => {
    const mock = (await open(page, "system"))!;
    await page.goto("/admin/accounts");
    await expect(page.getByTestId("admin-user-soc.admin")).toHaveCount(0);
    await expect(page.getByText(/SOC talebi|Talep var/)).toHaveCount(0);
    await shot(page, "rol-sistem-3-hesaplar");
    await page.getByRole("button", { name: "zeynep.b ayrıntılarını aç" }).focus();
    await page.keyboard.press("Enter");
    const panel = page.getByTestId("admin-user-panel");
    const promote = panel.getByRole("button", { name: "Yönetici yap" });
    await promote.focus();
    await page.keyboard.press("Enter");
    const box = page.getByTestId("admin-promote-confirm");
    await expect(box).toContainText("artık analiz yapamaz");
    await expect(box).toContainText("iki aşamalı doğrulama (MFA) kurması gerekir");
    await shot(page, "rol-sistem-4-yonetici-yap");
    await page.keyboard.press("Escape");
    await expect(promote).toBeFocused();
    await page.keyboard.press("Enter");
    await box.getByRole("button", { name: "Evet, Yönetici yap" }).click();
    await expect(page.getByTestId("admin-users-notice")).toContainText("zeynep.b artık Yönetici.");
    await expect(page.getByTestId("admin-user-zeynep.b")).toHaveCount(0);
    await expect(page).toHaveURL(/\/admin\/accounts$/);
    expect(mock.requests.find((r) => r.path === "/admin/users/19/role")!.body).toEqual({ role: "admin" });

    await page.goto("/admin/managers?user=19");
    await expect(panel.getByRole("button", { name: "Hesabı pasifleştir" })).toBeEnabled();
    await shot(page, "rol-sistem-5-yoneticiler");
    await panel.getByText("SOC Ekip Üyesi", { exact: true }).click();
    await panel.getByRole("button", { name: "Görevden al" }).click();
    await panel.getByRole("button", { name: "Evet, görevden al" }).click();
    await expect(page.getByTestId("admin-users-notice")).toContainText("zeynep.b görevden alındı; yeni rolü SOC Ekip Üyesi.");
    await expect(page.getByTestId("admin-user-zeynep.b")).toHaveCount(0);
  });

  test("Sistem Yöneticisi: silme penceresi, kullanıcı adını serbest bırakma, eksik Yönetici uyarısı", async ({ page }) => {
    const mock = (await open(page, "system"))!;
    await page.goto("/admin/accounts?user=8");
    await expect(page.getByTestId("admin-user-panel")).toBeVisible();
    await expect(page.getByTestId("manager-missing")).toHaveCount(0);
    const opener = page.getByTestId("admin-user-panel").getByRole("button", { name: "Hesabı sil" });
    await opener.click();
    const dialog = page.getByRole("dialog", { name: /sil/i });
    await expect(dialog).toContainText("Kullanıcı adı 24 saat boyunca kullanılamaz.");
    const release = dialog.getByRole("checkbox", { name: "Kullanıcı adını hemen serbest bırak" });
    await expect(release).not.toBeChecked();
    await shot(page, "rol-sistem-6-silme");
    await expectBlockingDialog(page);
    await page.keyboard.press("Escape");
    await expect(opener).toBeFocused();
    await opener.click();
    await dialog.getByRole("button", { name: "Vazgeç" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();
    await opener.click();
    await release.check();
    await dialog.getByRole("textbox").fill("eski.hesap");
    await dialog.getByRole("textbox").press("Enter");
    await expect(page.getByTestId("admin-users-notice")).toHaveText("eski.hesap: hesap silindi.");
    await expect(page.getByTestId("admin-users-notice")).toBeFocused();
    expect(mock.requests.find((r) => r.method === "DELETE")!.query.get("release_username")).toBe("true");

    // The only manager loses the duty: nobody is left for requests and announcements.
    await page.goto("/admin/managers?user=4");
    await page.getByRole("button", { name: "Görevden al" }).click();
    await page.getByRole("button", { name: "Evet, görevden al" }).click();
    await expect(page.getByTestId("manager-missing")).toContainText("SOC talepleri ve duyurular bekler");
    await page.goto("/");
    await expect(page.getByTestId("manager-missing")).toBeVisible();
    await shot(page, "rol-sistem-7-yonetici-yok");
  });

  test("rol oturum açıkken değişince menü ve sayfa yenilenir", async ({ page }) => {
    await open(page, "analyst");
    await page.goto("/cache");
    await expect(page.getByTestId("cache-tiles")).toBeVisible();
    await page.route("**/api/v1/auth/me", (route) =>
      route.fulfill({
        status: 200, contentType: "application/json",
        body: JSON.stringify({ username: "admin", role: "admin", admin_level: "manager", email: "admin@example.com", email_verified: true }),
      }),
    );
    await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
    await expect(page).toHaveURL(HOME);
    await expect(page.getByTestId("session-role")).toHaveText("Yönetici");
    await expect(page.getByRole("link", { name: "Cache", exact: true })).toHaveCount(0);
  });

  test("oturum yüklenirken hiçbir rolün menüsü görünmez", async ({ page }) => {
    await open(page, "system");
    let release = () => {};
    const held = new Promise<void>((resolve) => { release = resolve; });
    await page.route("**/api/v1/auth/refresh", async (route) => {
      await held;
      await route.fallback();
    });
    await page.goto("/");
    await expect(page.getByRole("banner").first()).toBeVisible();
    await expect(page.getByRole("navigation").getByRole("link")).toHaveCount(0);
    await expect(page.locator("main").getByRole("heading")).toHaveCount(0);
    release();
    await expect(page.getByTestId("admin-level")).toHaveText("Sistem Yöneticisi");
  });
});

test.describe("telefon (390 px)", () => {
  test.use(PHONE);

  test("silme penceresi ekranı kaplar ve ortada açılır", async ({ page }) => {
    await open(page, "system");
    await page.goto("/admin/accounts?user=8");
    const opener = page.getByTestId("admin-user-panel").getByRole("button", { name: "Hesabı sil" });
    await opener.click();
    await expect(page.getByRole("dialog", { name: /silinsin mi/ })).toBeVisible();
    await noOverflow(page);
    await shot(page, "rol-sistem-telefon-silme", false);
    await expectBlockingDialog(page);
    await page.keyboard.press("Escape");
    await expect(opener).toBeFocused();
  });

  for (const { name, role, title, menu } of ROLES) {
    test(`${name}: menü tam, taşma yok`, async ({ page }) => {
      await open(page, role);
      await page.goto("/");
      const main = page.getByRole("navigation", { name: "Ana navigasyon (mobil)" });
      const account = page.getByRole("navigation", { name: "Hesap bağlantıları" });
      await expect(main).toBeVisible();
      const shown = [...(await main.getByRole("link").allInnerTexts()), ...(await account.getByRole("link").allInnerTexts())];
      expect(shown.map((t) => t.trim())).toEqual(menu.map((m) => (m === "Kontrol Paneli" ? "Ana Sayfa" : m)));
      for (const link of [...(await main.getByRole("link").all()), ...(await account.getByRole("link").all())]) {
        expect((await link.boundingBox())!.height).toBeGreaterThanOrEqual(44);
      }
      if (role === "manager" || role === "system") await expect(page.getByRole("banner").first()).toContainText(title);
      await expect(page.getByText(/yükleniyor…/)).toHaveCount(0);
      await noOverflow(page);
      await shot(page, `rol-${name}-telefon`);

      // The narrowest supported phone: every label still fits inside its link.
      await page.setViewportSize({ width: 320, height: 800 });
      await noOverflow(page);
      const cut = await page.getByRole("navigation").getByRole("link").evaluateAll((links) =>
        links
          .filter((a) => {
            const range = document.createRange();
            range.selectNodeContents(a);
            const text = range.getBoundingClientRect();
            return text.width > 0 && (text.right > window.innerWidth || text.width > a.getBoundingClientRect().width);
          })
          .map((a) => a.textContent),
      );
      expect(cut).toEqual([]);
    });
  }
});
