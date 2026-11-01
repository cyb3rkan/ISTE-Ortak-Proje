/**
 * Doğrulama kodu "yeniden gönder" geri sayımı.
 *
 * Backend aynı amaç için 60 sn içinde yeni kod üretmez; arayüz bu süre
 * boyunca düğmeyi kapatıp kalan süreyi gösterir. Süre, kod gerçekten
 * gönderildiğinde başlar: yeniden gönderme isteğinden ve kayıttan sonra.
 * Ekran okuyucuya yalnızca başta ve sonda duyurulur (her saniye değil).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import { VerifyEmailPage } from "@/pages/VerifyEmailPage";
import type { VerifyEmailLocationState } from "@/pages/VerifyEmailPage";

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

const fetchMock = vi.fn();

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function renderPage(state?: VerifyEmailLocationState) {
  return render(
    <MemoryRouter initialEntries={[{ pathname: "/verify-email", state }]}>
      <VerifyEmailPage />
    </MemoryRouter>,
  );
}

const user = () => userEvent.setup({ advanceTimers: vi.advanceTimersByTime });

async function advance(seconds: number) {
  await act(async () => {
    vi.advanceTimersByTime(seconds * 1000);
  });
}

async function resend(u: ReturnType<typeof user>, response: Response) {
  fetchMock.mockResolvedValueOnce(response);
  await u.type(screen.getByTestId("verify-email"), "ayse@example.com");
  await u.click(screen.getByTestId("verify-resend"));
  await screen.findByTestId("verify-resend-result");
}

describe("yeni kod geri sayımı", () => {
  it("istekten sonra 60 sn düğmeyi kapatır, kalan süreyi gösterir, sonra açar", async () => {
    const u = user();
    renderPage();
    await resend(u, json({ status: "accepted", email_delivery: "configured" }, 202));

    expect(screen.getByTestId("verify-resend")).toBeDisabled();
    expect(screen.getByTestId("verify-resend-wait")).toHaveTextContent(
      "Yeni kodu 60 sn sonra isteyebilirsiniz",
    );
    await advance(18);
    expect(screen.getByTestId("verify-resend-wait")).toHaveTextContent("42 sn");
    await advance(42);
    expect(screen.getByTestId("verify-resend")).toBeEnabled();
    expect(screen.queryByTestId("verify-resend-wait")).not.toBeInTheDocument();
  });

  it("ekran okuyucuya yalnızca başta ve bitince duyurur", async () => {
    const u = user();
    renderPage();
    await resend(u, json({ status: "accepted", email_delivery: "configured" }, 202));

    const live = screen.getByTestId("verify-resend-live");
    expect(live).toHaveAttribute("aria-live", "polite");
    expect(live).toHaveTextContent("60 saniye sonra");
    expect(screen.getByTestId("verify-resend-wait")).not.toHaveAttribute("aria-live");
    await advance(10);
    expect(live).toHaveTextContent("60 saniye sonra");
    await advance(50);
    expect(live).toHaveTextContent("Artık yeni kod isteyebilirsiniz");
  });

  it("kayıttan gelince geri sayım baştan başlar", async () => {
    renderPage({ email: "ayse@example.com", notice: "registered" });
    expect(screen.getByTestId("verify-resend")).toBeDisabled();
    expect(screen.getByTestId("verify-resend-wait")).toHaveTextContent("60 sn");
    await advance(60);
    expect(screen.getByTestId("verify-resend")).toBeEnabled();
  });

  it.each([["login-unverified"], ["registered-no-delivery"]] as const)(
    "%s bildiriminde kod gönderilmediği için beklemez",
    (notice) => {
      renderPage({ email: "ayse@example.com", notice });
      expect(screen.getByTestId("verify-resend")).toBeEnabled();
      expect(screen.queryByTestId("verify-resend-wait")).not.toBeInTheDocument();
    },
  );

  it("istek başarısızsa geri sayım başlamaz", async () => {
    const u = user();
    renderPage();
    fetchMock.mockRejectedValueOnce(new TypeError("network down"));
    await u.type(screen.getByTestId("verify-email"), "ayse@example.com");
    await u.click(screen.getByTestId("verify-resend"));
    await screen.findByTestId("verify-resend-result");
    expect(screen.getByTestId("verify-resend")).toBeEnabled();
  });

  it("sekme arka plandayken de doğru süreyi gösterir (bitiş zamanına göre)", async () => {
    renderPage({ email: "ayse@example.com", notice: "registered" });
    // Timers throttled in a background tab: the clock moves, few ticks run.
    vi.setSystemTime(Date.now() + 45_000);
    await advance(1);
    expect(screen.getByTestId("verify-resend-wait")).toHaveTextContent("14 sn");
  });

  it("sayfadan çıkınca zamanlayıcı temizlenir", () => {
    const { unmount } = renderPage({ email: "ayse@example.com", notice: "registered" });
    expect(vi.getTimerCount()).toBeGreaterThan(0);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  });
});
