import { expect, test, type Page } from "./fixtures";

/**
 * API Key'lerim against the real backend with a temporary database. The test
 * server's checker accepts every key and calls no provider.
 */
const PASS = "E2E-Integration-Pass-1!";
const RAW_KEY = "e2e-sahte-key-0123456789-wxyz";

async function openKeys(page: Page, username: string) {
  await page.goto("/login");
  await page.getByLabel(/Kullanıcı Adı/i).fill(username);
  await page.getByLabel(/Parola/i).fill(PASS);
  await page.getByRole("button", { name: /^Giriş Yap$/ }).click();
  await expect(page.getByRole("button", { name: /Çıkış Yap/ }).first()).toBeVisible();
  await page.goto("/settings/api-keys#provider-zerobounce");
  return page.getByTestId("provider-key-zerobounce");
}

test("a key is saved as verified in one request and can be deleted", async ({ page }) => {
  const posts: string[] = [];
  page.on("request", (r) => {
    if (r.method() === "POST" && r.url().includes("/me/provider-keys/")) posts.push(new URL(r.url()).pathname);
  });
  const card = await openKeys(page, "e2e-analyst");
  await card.getByLabel("API key", { exact: true }).fill(RAW_KEY);
  await card.getByRole("button", { name: "Kaydet ve doğrula" }).click();
  await expect(card.getByTestId("provider-key-status")).toHaveText("Doğrulandı");
  await expect(card.getByText("••••wxyz")).toBeVisible();
  await expect(card.getByRole("status")).toContainText("Artık analizlerinizde bu key kullanılıyor");
  expect(posts).toEqual(["/api/v1/me/provider-keys/zerobounce"]);

  await page.reload();
  await expect(card.getByTestId("provider-key-status")).toHaveText("Doğrulandı");
  // The number comes from the suite's guard, never from the real ZeroBounce.
  await expect(page.getByTestId("usage-zerobounce")).toContainText("87 kredi kaldı");
  await card.getByRole("button", { name: "Sil" }).click();
  await card.getByRole("button", { name: "Evet, key'i sil" }).click();
  await expect(card.getByTestId("provider-key-status")).toHaveText("Key eklenmemiş");
});
