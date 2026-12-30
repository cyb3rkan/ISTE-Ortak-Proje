import { expect, test, type Page, type Route } from "@playwright/test";

import { installAdminApi, noOverflow, shot, type HistoryItem } from "./adminMock";
import { AI_QUOTA, installApiMock } from "./mock";

/**
 * AI comments, provider usage and announcements at desktop width and 390 px,
 * all against mocked endpoints. `ADMIN_SHOTS=<folder>` writes the screenshots.
 */
const NOW = new Date("2026-12-30T09:00:00Z");
const IOC = "198.51.100.7";
const RID = "11111111-1111-4111-8111-111111111111";
const RULES = {
  summary: "Kurallara göre: 9 motor bu IP'yi zararlı işaretledi.", key_findings: ["9 zararlı tespit"], recommendations: [],
  analyst_note: "", detection_confidence: 0.8, ai_confidence: 0, requires_human_review: false, why_malicious: [], why_benign: [],
  weak_signals: [], prioritized_recommendations: [], tags: [], confidence: 0, audit_trail: null, source: "deterministic",
};
const COMMENT = {
  ...RULES, source: "ai", ai_confidence: 0.7, requires_human_review: true,
  summary: "Bu IP birden çok kaynakta kötüye kullanımla ilişkili <b>görünüyor</b>; engellemeden önce kayıtlarınızı kontrol edin.",
};
const RESULT = {
  ioc: IOC, ioc_type: "ipv4",
  risk: {
    score: 72, level: "HIGH", verdict: "HIGH", reasons: ["9 zararlı tespit"], detection_confidence: 0.8,
    evidence_status: "complete", active_data_points: [], breakdown: { virustotal: 40, abuseipdb: 32 },
  },
  providers: [{ name: "VirusTotal", status: "success", data_summary: { malicious: 9 }, error: null, response_time_ms: 90 }],
  mitre: [], ai_analysis: RULES, meta: { from_cache: false, execution_time_ms: 12, request_id: "r" }, report_id: RID,
};
const usage = (provider: string, name: string, over: object) => ({
  provider, name, key_configured: true, used: null, limit: null, remaining: null, period: "day", resets_at: null,
  source: "counted", measured_at: null, requests_today: 0, ...over,
});
const MIDNIGHT = "2026-12-31T00:00:00Z";
const USAGE = [
  usage("virustotal", "VirusTotal", { used: 120, limit: 500, remaining: 380, resets_at: MIDNIGHT, source: "provider", measured_at: "2026-12-30T08:55:00Z", requests_today: 12 }),
  usage("abuseipdb", "AbuseIPDB", { used: 870, limit: 1000, remaining: 130, resets_at: MIDNIGHT, source: "provider", measured_at: "2026-12-30T08:40:00Z" }),
  usage("shodan", "Shodan", { requests_today: 12 }),
  usage("otx", "AlienVault OTX", { key_configured: false }),
  usage("crowdsec", "CrowdSec", { used: 120, limit: 120, remaining: 0, period: "month", resets_at: "2027-01-01T00:00:00Z" }),
  usage("zerobounce", "ZeroBounce", { remaining: 87, period: "credits", source: "provider", measured_at: "2026-12-30T08:55:00Z" }),
];
const HISTORY = (read: boolean | null): HistoryItem[] => [
  { id: 9, message: "Bu akşam 22:00'de kısa bir <b>bakım</b> yapılacak.", level: "warning", published_at: "2026-12-30T07:00:00Z", expires_at: "2026-12-30T20:00:00Z", ended_at: null, status: "active", read },
  { id: 8, message: "Yeni kullanım çubukları API Key'lerim sayfasında.", level: "info", published_at: "2026-12-29T07:00:00Z", expires_at: null, ended_at: "2026-12-30T07:00:00Z", status: "replaced", read },
  { id: 6, message: "Toplu analizde gecikme giderildi.", level: "info", published_at: "2026-12-26T07:00:00Z", expires_at: null, ended_at: "2026-12-27T07:00:00Z", status: "removed", read: read === null ? null : true },
  { id: 5, message: `Eski duyuru ${"uzunkelime".repeat(10)}`, level: "info", published_at: "2026-12-20T07:00:00Z", expires_at: "2026-12-21T07:00:00Z", ended_at: null, status: "expired", read: read === null ? null : true },
];

function json(route: Route, body: unknown, status = 200) {
  return route.fulfill({ status, contentType: status < 400 ? "application/json" : "application/problem+json", body: JSON.stringify(body) });
}

interface UserOptions {
  role?: string;
  quota?: object;
  /** Answer of the comment endpoint; the default is a written comment. */
  comment?: (route: Route) => Promise<void> | void;
}

async function openAs({ role = "analyst", quota, comment }: UserOptions = {}, page: Page) {
  const seen: string[] = [];
  page.on("request", (r) => seen.push(`${r.method()} ${new URL(r.url()).pathname.replace(/^.*\/api\/v1/, "")}`));
  await page.clock.setFixedTime(NOW);
  await installApiMock(page, { authed: true, role, enrichment: RESULT });
  const own = ["virustotal", "abuseipdb", "shodan", "crowdsec", "zerobounce"];
  await page.route("**/api/v1/me/provider-keys", (r) =>
    json(r, {
      encryption_configured: true,
      keys: USAGE.map((u) => ({
        provider: u.provider, name: u.name, status: own.includes(u.provider) ? "verified" : "not_configured",
        last4: own.includes(u.provider) ? "a1b2" : null, updated_at: null, checked_at: null, server_key_configured: false,
      })),
    }));
  await page.route("**/api/v1/me/provider-usage", (r) => json(r, { providers: USAGE }));
  await page.route("**/api/v1/me/provider-usage/*/refresh", (r) => {
    const id = r.request().url().split("/").at(-2);
    return json(r, { ...USAGE.find((u) => u.provider === id), refreshed: true, next_refresh_at: "2026-12-30T09:10:00Z" });
  });
  if (quota) await page.route("**/api/v1/me/ai-quota", (r) => json(r, quota));
  await page.route(`**/api/v1/reports/${RID}/ai-comment`, comment ?? ((r) =>
    json(r, { report_id: RID, ai_analysis: COMMENT, reused: false, saved: true, quota: { ...AI_QUOTA, used: 4, remaining: 6 } })));
  await page.route(`**/api/v1/reports/${RID}`, (r) =>
    json(r, { report_id: RID, format: "json", metadata: {}, created_at: "2026-12-30T08:00:00Z", content: { ...RESULT, report_id: null } }));
  await page.route("**/api/v1/enrich/batch", (r) =>
    json(r, { results: [RESULT], errors: [], summary: { total: 1, unique: 1, success: 1, failed: 0, duplicates_removed: 0 } }));
  return seen;
}

async function analyse(page: Page) {
  await page.goto("/analyze");
  await page.getByTestId("enrich-ioc").fill(IOC);
  await page.getByTestId("enrich-submit").click();
  await expect(page.getByTestId("verdict-hero")).toContainText(IOC);
}

/** WCAG AA (4.5:1) of every visible text inside `testId`, over the composited backgrounds. */
async function expectContrast(page: Page, testId: string) {
  const bad = await page.getByTestId(testId).first().evaluate((root) => {
    const canvas = document.createElement("canvas").getContext("2d", { willReadFrequently: true })!;
    const rgba = (css: string): number[] => {
      canvas.clearRect(0, 0, 1, 1);
      canvas.fillStyle = css;
      canvas.fillRect(0, 0, 1, 1);
      const d = canvas.getImageData(0, 0, 1, 1).data;
      return [d[0], d[1], d[2], d[3] / 255];
    };
    const over = (top: number[], under: number[]) => [0, 1, 2].map((i) => top[i] * top[3] + under[i] * (1 - top[3]));
    const lum = (c: number[]) => {
      const [r, g, b] = c.map((v) => (v / 255 <= 0.03928 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const out: string[] = [];
    for (const el of [root, ...root.querySelectorAll("*")]) {
      const own = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent!.trim());
      const box = el.getBoundingClientRect();
      if (!own || box.width < 2 || box.height < 2) continue;
      if (el.closest(":disabled")) continue; // inactive controls are exempt (1.4.3)
      const chain: Element[] = [];
      for (let e: Element | null = el; e; e = e.parentElement) chain.unshift(e);
      // The lightest page background of the dark theme's gradient.
      let bg = [24, 24, 52];
      for (const e of chain) bg = over(rgba(getComputedStyle(e).backgroundColor), bg);
      const fg = over(rgba(getComputedStyle(el).color), bg);
      const [hi, lo] = [lum(fg), lum(bg)].sort((a, b) => b - a);
      const ratio = (hi + 0.05) / (lo + 0.05);
      if (ratio < 4.5) out.push(`${ratio.toFixed(2)} ${el.textContent!.trim().slice(0, 40)}`);
    }
    return out;
  });
  expect(bad, testId).toEqual([]);
}

for (const [size, device] of [
  ["masaustu", { viewport: { width: 1440, height: 900 } }],
  ["390px", { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true }],
] as const) {
  const pic = async (page: Page, name: string) => {
    await noOverflow(page);
    // The page scrolls inside <main>: let the picture grow to the whole content.
    if (process.env.ADMIN_SHOTS) {
      const height = await page.evaluate(() => {
        const main = document.querySelector("main")!;
        return Math.min(3000, window.innerHeight + main.scrollHeight - main.clientHeight);
      });
      const before = page.viewportSize()!;
      await page.setViewportSize({ width: before.width, height });
      await shot(page, `${size}-${name}`, false);
      await page.setViewportSize(before);
    }
  };

  test.describe(`${size}`, () => {
    test.use({ ...device, timezoneId: "Europe/Istanbul", locale: "tr-TR" });

    test("yorum: hazır, hazırlanıyor, yazıldı; /enrich yeniden çağrılmaz", async ({ page }) => {
      let release = () => {};
      const gate = new Promise<void>((r) => (release = r));
      const seen = await openAs({
        comment: async (route) => {
          await gate;
          await json(route, { report_id: RID, ai_analysis: COMMENT, reused: false, saved: true, quota: { ...AI_QUOTA, used: 4, remaining: 6 } });
        },
      }, page);
      await analyse(page);
      const card = page.getByTestId("ai-comment");
      await expect(card).toContainText("Bugün 7/10 hak kaldı");
      await expectContrast(page, "ai-comment");
      await pic(page, "yorum-1-hazir");
      await card.getByRole("button").dblclick();
      await expect(card.getByRole("button")).toHaveText("Hazırlanıyor…");
      await pic(page, "yorum-2-hazirlaniyor");
      release();
      await expect(card).toHaveAttribute("data-state", "written");
      await expect(card).toContainText("Bugün 6/10 hak kaldı");
      await expect(page.getByTestId("verdict-hero")).toContainText("<b>görünüyor</b>");
      await expect(page.getByRole("img", { name: "Risk skoru 72/100" })).toBeVisible();
      await expectContrast(page, "ai-comment");
      await pic(page, "yorum-3-yazildi");
      expect(seen.filter((r) => r === "POST /enrich")).toHaveLength(1);
      expect(seen.filter((r) => r.endsWith("/ai-comment"))).toHaveLength(1);
      const stored = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }));
      expect(stored).not.toContain("görünüyor");
    });

    test("yorum: hata, hak bitti, kapalı", async ({ page }) => {
      await openAs({
        comment: (route) => json(route, {
          type: "https://errors.ioc-enricher.local/ai-unreachable", title: "x", status: 503, detail: "ham", quota: AI_QUOTA,
        }, 503),
      }, page);
      await analyse(page);
      const card = page.getByTestId("ai-comment");
      await card.getByRole("button").click();
      await expect(card.getByRole("alert")).toContainText("ulaşılamadı");
      await expectContrast(page, "ai-comment");
      await pic(page, "yorum-4-hata");
      for (const [name, body, text] of [
        ["yorum-5-hak-bitti", { available: true, quota: { limit: 10, used: 10, remaining: 0, resets_at: MIDNIGHT } }, "Bugünkü yorum hakkınız doldu. Haklar yarın 03:00 yenilenir."],
        ["yorum-6-kapali", { available: false, quota: { ...AI_QUOTA, resets_at: MIDNIGHT } }, "Yapay zekâ yorumu şu anda kapalı. Haklar yarın 03:00 yenilenir."],
      ] as const) {
        await page.route("**/api/v1/me/ai-quota", (r) => json(r, body));
        await analyse(page);
        await expect(card).toContainText(text);
        await expect(card.getByRole("button")).toBeDisabled();
        await expectContrast(page, "ai-comment");
        await pic(page, name);
      }
    });

    test("yorum: toplu detay ve kayıtlı rapor", async ({ page }) => {
      await openAs({}, page);
      await page.goto("/analyze/batch");
      await page.getByRole("textbox").fill(IOC);
      await page.getByTestId("batch-submit").click();
      await page.getByRole("button", { name: `${IOC} için detaylı raporu göster` }).click();
      const panel = page.getByTestId("batch-detail-panel");
      await expect(panel.getByRole("button", { name: "Raporu kaydet" })).toHaveCount(0);
      await panel.getByRole("button", { name: "Yapay zekâ yorumu al" }).click();
      await expect(panel.getByTestId("human-review-banner")).toBeVisible();
      await pic(page, "yorum-7-toplu-detay");
      await page.goto(`/reports/${RID}`);
      await page.getByRole("button", { name: "Yapay zekâ yorumu al" }).click();
      await expect(page.getByTestId("ai-comment")).toHaveAttribute("data-state", "written");
      await pic(page, "yorum-8-rapor-sayfasi");
    });

    test("kullanım: API Key'lerim, analiz özeti ve toplu analiz uyarısı", async ({ page }) => {
      const seen = await openAs({}, page);
      await page.goto("/settings/api-keys");
      await expect(page.getByTestId("usage-crowdsec")).toContainText("Kota doldu");
      await expect(page.getByTestId("usage-bar-virustotal")).toHaveAttribute("data-level", "normal");
      await expect(page.getByTestId("usage-bar-abuseipdb")).toHaveAttribute("data-level", "warn");
      await expect(page.getByTestId("usage-bar-shodan")).toHaveCount(0);
      await expect(page.getByRole("button", { name: "VirusTotal kullanımını yenile" })).toBeDisabled();
      await expect(page.getByTestId("usage-virustotal")).toContainText("12:10 sonrasında yenilenebilir");
      expect(seen.filter((r) => r.endsWith("/refresh") && r.includes("provider-usage"))).toHaveLength(2);
      await expectContrast(page, "usage-panel");
      await pic(page, "kullanim-1-api-keylerim");

      await page.goto("/analyze");
      await expect(page.getByTestId("usage-strip")).toContainText("120/500");
      await expectContrast(page, "usage-strip");
      await pic(page, "kullanim-2-analiz-ozeti");

      await page.goto("/analyze/batch");
      await page.getByRole("textbox").fill(Array.from({ length: 25 }, (_, i) => `45.33.32.${i + 1}`).join("\n"));
      await expect(page.getByTestId("batch-shortfall")).toContainText("CrowdSec: yaklaşık 25 sorgu gerekiyor, 0 kaldı");
      await expect(page.getByTestId("batch-crowdsec-quota")).toHaveCount(0);
      await expect(page.getByTestId("batch-submit")).toBeEnabled();
      await expectContrast(page, "batch-shortfall");
      await pic(page, "kullanim-3-toplu-uyari");
    });

    test("duyurular: rozet, liste, okundu", async ({ page }) => {
      await openAs({ role: "user" }, page);
      let unread = 2;
      const read: unknown[] = [];
      await page.route("**/api/v1/announcements", (r) => json(r, { announcements: HISTORY(unread === 0), unread_count: unread }));
      await page.route("**/api/v1/announcements/read", (r) => {
        read.push(r.request().postDataJSON());
        unread = 0;
        return json(r, { unread_count: 0 });
      });
      await page.goto("/");
      const link = page.getByRole("link", { name: /^Duyurular\s*, 2 okunmamış duyuru$/ });
      await expect(link).toBeVisible();
      await pic(page, "duyurular-1-rozet");
      await link.click();
      await expect(page.getByTestId("announcement-9")).toContainText("<b>bakım</b>");
      await expect(page.getByTestId("unread-badge")).toHaveCount(0);
      expect(read).toEqual([{ up_to_id: 9 }]);
      for (const id of [9, 8, 6, 5]) await expectContrast(page, `announcement-${id}`);
      await pic(page, "duyurular-2-kullanici");
      await expect(page.getByRole("button", { name: /Kalıcı sil/ })).toHaveCount(0);
    });

    test("duyurular: Yönetici yayınlar, kaldırır, kalıcı siler; kullanıcı detayında kullanım", async ({ page }) => {
      const mock = await installAdminApi(page, "manager");
      mock.history = HISTORY(true).slice(1);
      mock.announcement = { message: "Yayındaki duyuru", level: "warning", expires_at: null, updated_at: "2026-12-29T08:00:00Z" };
      await page.goto("/admin/announcement");
      await expect(page).toHaveURL(/\/announcements$/);
      await expect(page.getByTestId("announcement-100")).toBeVisible();
      await expectContrast(page, "announcement-current");
      await pic(page, "duyurular-3-yonetici");
      const entry = page.getByTestId("announcement-8");
      await entry.getByRole("button", { name: /Kalıcı sil/ }).click();
      await expect(entry).toContainText("Geçmişten silinir ve geri alınamaz");
      await expectContrast(page, "announcement-8");
      await pic(page, "duyurular-4-kalici-silme-onayi");
      await entry.getByRole("button", { name: "Evet, kalıcı sil" }).click();
      await expect(entry).toHaveCount(0);
      await page.getByRole("button", { name: "Duyuruyu kaldır" }).click();
      await page.getByRole("button", { name: "Evet, kaldır" }).click();
      await expect(page.getByTestId("announcement-99")).toContainText("Yayından kaldırıldı");

      await page.goto("/admin/users?user=27");
      await expect(page.getByTestId("admin-user-usage")).toContainText("Bugünkü yapay zekâ yorumu: 2");
      await expectContrast(page, "admin-user-usage");
      await noOverflow(page);
      await page.getByTestId("admin-user-usage").scrollIntoViewIfNeeded();
      await shot(page, `${size}-kullanim-4-yonetici-kullanici-detayi`, false);
    });

    test("Sistem Yöneticisi: yapay zekâ kartı ve key uyarısı; duyuruda düğme ve rozet yok", async ({ page }) => {
      const mock = await installAdminApi(page, "system");
      await page.goto("/");
      const card = page.getByTestId("system-ai");
      await expect(card).toContainText("14 / 100");
      await expectContrast(page, "system-ai");
      await pic(page, "yorum-9-sistem-karti");
      await card.getByRole("button", { name: "Yapay zekâyı kapat" }).click();
      await card.getByRole("button", { name: "Evet, kapat" }).click();
      await expect(card.getByText("Yapay zekâ yorumu kapatıldı.")).toBeVisible();
      mock.ai = { ...mock.ai, enabled: true, available: true, last_call: { result: "key_rejected", at: "2026-12-29T08:30:00Z" } };
      await page.reload();
      await expect(card.getByRole("alert")).toContainText("key'i reddetti");
      await expectContrast(page, "system-ai");
      await pic(page, "yorum-10-sistem-key-gecersiz");
      mock.history = HISTORY(null).slice(1);
      await page.goto("/announcements");
      await expect(page.getByTestId("announcement-8")).toBeVisible();
      await expect(page.getByTestId("unread-badge")).toHaveCount(0);
      await expect(page.getByRole("button", { name: /Kalıcı sil|Yayınla/ })).toHaveCount(0);
      await pic(page, "duyurular-5-sistem-yoneticisi");
    });
  });
}
