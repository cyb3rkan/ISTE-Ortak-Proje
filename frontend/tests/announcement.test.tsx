/** Duyuru: üst bant (oturum açmış herkes) ve yönetici panelindeki Duyuru sekmesi. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthUser } from "@/auth/authTypes";
import { clearAccessToken, setAccessToken, setSessionLostHandler } from "@/auth/tokenStore";
import { AnnouncementBanner, AnnouncementProvider, POLL_MS } from "@/components/announcement/Announcement";
import { AdminUsersPage } from "@/pages/AdminUsersPage";
import { EMPTY_AUDIT, MANAGER, SYSTEM, account, json, problem, renderAs, stubApi, type Reply } from "./support/adminHarness";

const USER: AuthUser = { username: "ayse", role: "user", email: "a@example.com", email_verified: true };
const A = { message: "Bakım <b>22:00</b>'de\nİkinci satır", level: "warning", expires_at: null, updated_at: "2026-12-29T12:00:00Z" };
const wrap = (a: unknown) => json({ announcement: a });
const SHELL = <AnnouncementProvider><AnnouncementBanner /><p>sayfa</p></AnnouncementProvider>;

let hidden = false;
function setHidden(value: boolean) {
  hidden = value;
  act(() => { document.dispatchEvent(new Event("visibilitychange")); });
}

beforeEach(() => {
  hidden = false;
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  localStorage.clear();
  setAccessToken("t");
});
afterEach(() => {
  vi.useRealTimers();
  setSessionLostHandler(null);
  clearAccessToken();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("üst bant", () => {
  it("metni düz yazı olarak basar", async () => {
    stubApi({ "GET /announcement": wrap(A) });
    renderAs(USER, SHELL, "/");
    const banner = await screen.findByTestId("announcement-banner");
    expect(banner).toHaveTextContent("Bakım <b>22:00</b>'de");
    expect(banner.querySelector("b")).toBeNull();
    expect(banner).toHaveTextContent("Önemli duyuru");
  });

  it("oturum yoksa istek atmaz", () => {
    const { mock } = stubApi({});
    renderAs(null, SHELL, "/");
    expect(mock).not.toHaveBeenCalled();
  });

  it("kapatılınca yalnızca updated_at saklanır; yeni duyuruda tekrar çıkar", async () => {
    let current: unknown = A;
    stubApi({ "GET /announcement": () => wrap(current) });
    const first = renderAs(USER, SHELL, "/");
    await userEvent.click(await screen.findByRole("button", { name: "Duyuruyu kapat" }));
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
    expect(Object.values({ ...localStorage })).toEqual([A.updated_at]);
    first.unmount();

    const second = renderAs(USER, SHELL, "/");
    await act(async () => { await Promise.resolve(); });
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
    second.unmount();

    current = { ...A, updated_at: "2026-12-29T13:00:00Z" };
    renderAs(USER, SHELL, "/");
    expect(await screen.findByTestId("announcement-banner")).toBeInTheDocument();
  });

  it("tarayıcı depolaması kullanılamazsa da görünür ve kapanır", async () => {
    vi.stubGlobal("localStorage", { getItem() { throw new Error("no"); }, setItem() { throw new Error("no"); } });
    stubApi({ "GET /announcement": wrap(A) });
    renderAs(USER, SHELL, "/");
    await userEvent.click(await screen.findByRole("button", { name: "Duyuruyu kapat" }));
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
  });

  it.each<[string, Reply]>([
    ["503", problem("authentication-unavailable", 503)],
    ["404", problem("http-404", 404)],
    ["ağ hatası", () => Promise.reject(new TypeError("offline"))],
    ["bozuk yanıt", json({ announcement: { message: 5 } })],
  ])("%s: bant çıkmaz, sayfa etkilenmez", async (_l, reply) => {
    const { mock } = stubApi({ "GET /announcement": reply });
    renderAs(USER, SHELL, "/");
    await waitFor(() => expect(mock).toHaveBeenCalled());
    await act(async () => { await Promise.resolve(); });
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByText("sayfa")).toBeInTheDocument();
  });

  it("401 oturum yenilemez ve oturumu düşürmez; yeni token gelince yeniden sorar", async () => {
    const lost = vi.fn();
    setSessionLostHandler(lost);
    let ok = false;
    const { mock, calls } = stubApi({ "GET /announcement": () => (ok ? wrap(A) : problem("authentication-required", 401)) });
    renderAs(USER, SHELL, "/");
    await waitFor(() => expect(mock).toHaveBeenCalledTimes(1));
    await act(async () => { await new Promise((r) => setTimeout(r, 10)); });
    expect(calls("POST /auth/refresh")).toHaveLength(0);
    expect(lost).not.toHaveBeenCalled();
    ok = true;
    act(() => setAccessToken("yeni"));
    expect(await screen.findByTestId("announcement-banner")).toBeInTheDocument();
  });

  it("sekme gizliyken sorgulamaz; dönünce ve 5 dakikada bir sorgular", async () => {
    vi.useFakeTimers();
    const { mock } = stubApi({ "GET /announcement": () => wrap(null) });
    hidden = true;
    renderAs(USER, SHELL, "/");
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_MS * 3); });
    expect(mock).not.toHaveBeenCalled();
    setHidden(false);
    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    expect(mock).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_MS); });
    expect(mock).toHaveBeenCalledTimes(2);
    expect(POLL_MS).toBe(300_000);
  });

  it("bitiş zamanı gelince kendiliğinden kaybolur", async () => {
    vi.useFakeTimers({ now: new Date("2026-12-29T12:00:00Z") });
    let current: unknown = { ...A, expires_at: "2026-12-29T12:01:00Z" };
    stubApi({ "GET /announcement": () => wrap(current) });
    renderAs(USER, SHELL, "/");
    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    expect(screen.getByTestId("announcement-banner")).toBeInTheDocument();
    current = null;
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
  });
});

describe.each([["Sistem Yöneticisi", SYSTEM], ["Yönetici", MANAGER]])("Duyuru sekmesi — %s", (_l, admin) => {
  function open(more: Record<string, Reply>) {
    const api = stubApi({ "GET /admin/users": json({ users: [account()] }), "GET /admin/audit": EMPTY_AUDIT, ...more });
    renderAs(admin, <AnnouncementProvider><AnnouncementBanner /><AdminUsersPage /></AnnouncementProvider>, "/admin/users?tab=announcement");
    return api;
  }

  it("önizler, yayınlar ve bandı hemen gösterir", async () => {
    const saved = { message: "Bakım <i>var</i>", level: "warning", expires_at: null, updated_at: "2026-12-29T14:00:00Z" };
    const { calls } = open({ "GET /announcement": wrap(null), "PUT /admin/announcement": wrap(saved) });
    const publish = await screen.findByRole("button", { name: "Yayınla" });
    expect(publish).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Duyuru metni"), "Bakım <i>var</i>");
    await userEvent.click(screen.getByRole("radio", { name: "Uyarı" }));
    const preview = screen.getByTestId("announcement-preview");
    expect(preview).toHaveTextContent("Bakım <i>var</i>");
    expect(preview.querySelector("i")).toBeNull();
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
    await userEvent.click(publish);
    expect(await screen.findByTestId("announcement-banner")).toHaveTextContent("Bakım <i>var</i>");
    expect(screen.getByText("Duyuru yayınlandı.")).toBeInTheDocument();
    expect(JSON.parse(String(calls("PUT /admin/announcement")[0].init.body))).toEqual({
      message: "Bakım <i>var</i>", level: "warning", expires_at: null,
    });
  });

  it("onayla kaldırır", async () => {
    const { calls } = open({ "GET /announcement": wrap(A), "DELETE /admin/announcement": json({ cleared: true }) });
    const now = await screen.findByTestId("announcement-current");
    await userEvent.click(within(now).getByRole("button", { name: "Duyuruyu kaldır" }));
    expect(calls("DELETE /admin/announcement")).toHaveLength(0);
    await userEvent.click(within(now).getByRole("button", { name: "Evet, kaldır" }));
    expect(await screen.findByText("Duyuru kaldırıldı.")).toBeInTheDocument();
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
  });

  it("geçmiş bitiş zamanında istek göndermez", async () => {
    const { calls } = open({ "GET /announcement": wrap(null) });
    await userEvent.type(await screen.findByLabelText("Duyuru metni"), "x");
    fireEvent.change(screen.getByLabelText(/Bitiş zamanı/), { target: { value: "2020-01-01T10:00" } });
    await userEvent.click(screen.getByRole("button", { name: "Yayınla" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Bitiş zamanı gelecekte olmalı.");
    expect(calls("PUT /admin/announcement")).toHaveLength(0);
  });

  it("429 ve mfa-required anlaşılır gösterilir, metin kaybolmaz", async () => {
    open({ "GET /announcement": wrap(null), "PUT /admin/announcement": problem("mfa-required", 403) });
    const box = await screen.findByLabelText("Duyuru metni");
    await userEvent.type(box, "Merhaba");
    await userEvent.click(screen.getByRole("button", { name: "Yayınla" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("iki aşamalı doğrulamayla giriş yapın");
    expect(box).toHaveValue("Merhaba");
  });
});
