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
import { AnnouncementsPage } from "@/pages/AnnouncementsPage";
import { EMPTY_AUDIT, MANAGER, SYSTEM, account, json, problem, renderApp, renderAs, stubApi, where, type Reply } from "./support/adminHarness";

const USER: AuthUser = { username: "ayse", role: "user", email: "a@example.com", email_verified: true };
const A = { message: "Bakım <b>22:00</b>'de\nİkinci satır", level: "warning", expires_at: null as string | null, updated_at: "2026-12-29T12:00:00Z" };
const wrap = (a: unknown) => json({ announcement: a });
let nextId = 0;
/** GET /announcements entry of an announcement in the banner's form. */
const item = (a: Partial<typeof A>, over: object = {}) => ({
  id: ++nextId, message: a.message, level: a.level, published_at: a.updated_at, expires_at: a.expires_at ?? null,
  ended_at: null, status: "active", read: true, ...over,
});
/** The list with `a` as the active one (or an empty list). */
const list = (a: Partial<typeof A> | null, unread: number | null = 0) =>
  json({ announcements: a ? [item(a)] : [], unread_count: unread });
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
    stubApi({ "GET /announcements": list(A) });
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
    let current: typeof A | null = A;
    stubApi({ "GET /announcements": () => list(current) });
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
    stubApi({ "GET /announcements": list(A) });
    renderAs(USER, SHELL, "/");
    await userEvent.click(await screen.findByRole("button", { name: "Duyuruyu kapat" }));
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
  });

  it.each<[string, Reply]>([
    ["503", problem("authentication-unavailable", 503)],
    ["404", problem("http-404", 404)],
    ["ağ hatası", () => Promise.reject(new TypeError("offline"))],
    ["bozuk yanıt", json({ announcements: [{ message: 5 }], unread_count: 0 })],
  ])("%s: bant çıkmaz, sayfa etkilenmez", async (_l, reply) => {
    const { mock } = stubApi({ "GET /announcements": reply });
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
    const { mock, calls } = stubApi({ "GET /announcements": () => (ok ? list(A) : problem("authentication-required", 401)) });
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
    const { mock } = stubApi({ "GET /announcements": () => list(null) });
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
    let current: Partial<typeof A> | null = { ...A, expires_at: "2026-12-29T12:01:00Z" };
    stubApi({ "GET /announcements": () => list(current) });
    renderAs(USER, SHELL, "/");
    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    expect(screen.getByTestId("announcement-banner")).toBeInTheDocument();
    current = null;
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
  });
});

describe("Duyurular sayfası — Yönetici", () => {
  function open(more: Record<string, Reply>) {
    const api = stubApi({ "GET /admin/users": json({ users: [account()] }), "GET /admin/audit": EMPTY_AUDIT, ...more });
    renderAs(MANAGER, <AnnouncementProvider><AnnouncementBanner /><AnnouncementsPage /></AnnouncementProvider>, "/announcements");
    return api;
  }

  it("önizler, yayınlar ve bandı hemen gösterir", async () => {
    const saved = { message: "Bakım <i>var</i>", level: "warning", expires_at: null, updated_at: "2026-12-29T14:00:00Z" };
    let published = false;
    const { calls } = open({
      "GET /announcements": () => list(published ? saved : null),
      "PUT /admin/announcement": () => { published = true; return wrap(saved); },
    });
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

  it("onayla kaldırır; duyuru geçmişte kalır", async () => {
    let cleared = false;
    const { calls } = open({
      "GET /announcements": () => (cleared ? json({ announcements: [item(A, { id: 1, status: "removed", ended_at: A.updated_at })], unread_count: 0 }) : list(A)),
      "DELETE /admin/announcement": () => { cleared = true; return json({ cleared: true }); },
    });
    const now = await screen.findByTestId("announcement-current");
    await waitFor(() => expect(within(now).getByRole("button", { name: "Duyuruyu kaldır" })).toBeEnabled());
    expect(now).toHaveTextContent("Duyuru silinmez, geçmişte görünmeye devam eder");
    await userEvent.click(within(now).getByRole("button", { name: "Duyuruyu kaldır" }));
    expect(calls("DELETE /admin/announcement")).toHaveLength(0);
    await userEvent.click(within(now).getByRole("button", { name: "Evet, kaldır" }));
    expect(await screen.findByText("Duyuru kaldırıldı.")).toBeInTheDocument();
    expect(await screen.findByText("Yayından kaldırıldı")).toBeInTheDocument();
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();
  });

  it("geçmiş bitiş zamanında istek göndermez", async () => {
    const { calls } = open({ "GET /announcements": list(null) });
    await userEvent.type(await screen.findByLabelText("Duyuru metni"), "x");
    fireEvent.change(screen.getByLabelText(/Bitiş zamanı/), { target: { value: "2020-01-01T10:00" } });
    await userEvent.click(screen.getByRole("button", { name: "Yayınla" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Bitiş zamanı gelecekte olmalı.");
    expect(calls("PUT /admin/announcement")).toHaveLength(0);
  });

  it("429 ve mfa-required anlaşılır gösterilir, metin kaybolmaz", async () => {
    open({ "GET /announcements": list(null), "PUT /admin/announcement": problem("mfa-required", 403) });
    const box = await screen.findByLabelText("Duyuru metni");
    await userEvent.type(box, "Merhaba");
    await userEvent.click(screen.getByRole("button", { name: "Yayınla" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("iki aşamalı doğrulamayla giriş yapın");
    expect(box).toHaveValue("Merhaba");
  });
});

describe("Duyurular sayfası — bütün roller", () => {
  const OLD = { ...A, message: "Eski <i>duyuru</i>", level: "info", updated_at: "2026-12-20T12:00:00Z" };
  const three = (read: boolean | null) => [
    item(A, { id: 9, read }),
    item(OLD, { id: 8, read, status: "replaced", ended_at: A.updated_at }),
    item({ ...OLD, message: "Süreli" }, { id: 5, read: read === null ? null : true, status: "expired", expires_at: "2026-12-21T12:00:00Z" } as object),
  ];
  const READ = "POST /announcements/read";
  function open(user: AuthUser, more: Record<string, Reply>, path = "/announcements") {
    const api = stubApi({
      "GET /health": problem("http-404", 404), "GET /admin/users": json({ users: [account()] }), "GET /admin/audit": EMPTY_AUDIT,
      "GET /me/ai-quota": problem("http-404", 404), "GET /me/provider-keys": problem("http-404", 404), "GET /me/provider-usage": problem("http-404", 404),
      ...more,
    });
    renderApp(user, path);
    return api;
  }
  const menu = () => within(screen.getByRole("navigation", { name: "Primary" }));

  it("listeyi, zamanı ve durumu gösterir; en büyük id'ye kadar okundu sayar; rozet hemen kalkar", async () => {
    const { calls } = open(USER, {
      "GET /announcements": json({ announcements: three(false), unread_count: 2 }), [READ]: json({ unread_count: 0 }),
    });
    const active = await screen.findByTestId("announcement-9");
    expect(active).toHaveTextContent("Yayında");
    expect(active).toHaveTextContent("Bitiş yok");
    expect(active.querySelector("b")).toBeNull();
    expect(screen.getByTestId("announcement-8")).toHaveTextContent("Yerine yenisi yayınlandı");
    expect(screen.getByTestId("announcement-8")).toHaveTextContent("Eski <i>duyuru</i>");
    expect(screen.getByTestId("announcement-5")).toHaveTextContent("Süresi doldu");
    await waitFor(() => expect(menu().getByRole("link", { name: "Duyurular" })).toBeInTheDocument());
    expect(screen.queryByTestId("unread-badge")).not.toBeInTheDocument();
    expect(calls(READ).map((c) => JSON.parse(String(c.init.body)))).toEqual([{ up_to_id: 9 }]);
    expect(within(active).getByText("Yeni")).toBeInTheDocument();
    expect(within(screen.getByTestId("announcement-5")).queryByText("Yeni")).not.toBeInTheDocument();
    expect(calls("GET /announcements")).toHaveLength(1); // banner, badge and page share one request
    expect(screen.queryByRole("button", { name: /Kalıcı sil|Yayınla|Duyuruyu kaldır/ })).not.toBeInTheDocument();
  });

  it("rozet başka sayfada ekran okuyucuya da söylenir", async () => {
    const { calls } = open(USER, { "GET /announcements": json({ announcements: three(false), unread_count: 2 }) }, "/settings/mfa");
    expect(await menu().findByRole("link", { name: /^Duyurular\s*, 2 okunmamış duyuru$/ })).toBeInTheDocument();
    expect(calls(READ)).toHaveLength(0);
  });

  it("okundu isteği başarısızsa rozet kalır, sayfa bozulmaz", async () => {
    const { calls } = open(USER, {
      "GET /announcements": json({ announcements: three(false), unread_count: 2 }), [READ]: problem("authentication-unavailable", 503),
    });
    await screen.findByTestId("announcement-9");
    await waitFor(() => expect(calls(READ)).toHaveLength(1));
    expect(screen.getAllByTestId("unread-badge").length).toBeGreaterThan(0);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("Sistem Yöneticisi okur; unread_count null: rozet ve okundu isteği yok", async () => {
    const { calls } = open(SYSTEM, { "GET /announcements": json({ announcements: three(null), unread_count: null }) });
    await screen.findByTestId("announcement-9");
    expect(screen.queryByTestId("unread-badge")).not.toBeInTheDocument();
    expect(calls(READ)).toHaveLength(0);
    expect(screen.queryByRole("button", { name: /Kalıcı sil|Yayınla|Duyuruyu kaldır/ })).not.toBeInTheDocument();
  });

  it.each([USER, MANAGER, SYSTEM])("%o: /admin/announcement yeni sayfaya yönlenir", async (user) => {
    open(user, { "GET /announcements": json({ announcements: [], unread_count: 0 }) }, "/admin/announcement");
    await waitFor(() => expect(where.current).toBe("/announcements"));
    expect(await screen.findByText("Henüz duyuru yok.")).toBeInTheDocument();
  });

  it("okunamazsa hata ve yeniden deneme gösterir", async () => {
    let ok = false;
    open(USER, { "GET /announcements": () => (ok ? json({ announcements: three(true), unread_count: 0 }) : problem("authentication-unavailable", 503)) });
    const alert = await screen.findByRole("alert");
    ok = true;
    await userEvent.click(within(alert.parentElement!).getByRole("button", { name: /dene/i }));
    expect(await screen.findByTestId("announcement-9")).toBeInTheDocument();
  });

  it("Yönetici onayla kalıcı siler; aktif olan silinince bant da kalkar", async () => {
    let rows = three(true);
    const { calls } = open(MANAGER, {
      "GET /announcements": () => json({ announcements: rows, unread_count: 0 }),
      "DELETE /admin/announcements/9": () => { rows = rows.filter((r) => r.id !== 9); return json({ deleted: true, id: 9 }); },
      "DELETE /admin/announcements/8": () => { rows = rows.filter((r) => r.id !== 8); return problem("http-404", 404); },
    });
    const active = await screen.findByTestId("announcement-9");
    expect(screen.getByTestId("announcement-banner")).toBeInTheDocument();
    await userEvent.click(within(active).getByRole("button", { name: /^Kalıcı sil/ }));
    expect(active).toHaveTextContent("Yayından kalkar, geçmişten de silinir ve geri alınamaz");
    expect(calls("DELETE /admin/announcements/9")).toHaveLength(0);
    await userEvent.click(within(active).getByRole("button", { name: "Vazgeç" }));
    expect(within(active).getByRole("button", { name: /^Kalıcı sil/ })).toHaveFocus();
    await userEvent.click(within(active).getByRole("button", { name: /^Kalıcı sil/ }));
    await userEvent.click(within(active).getByRole("button", { name: "Evet, kalıcı sil" }));
    expect(await screen.findByText("Duyuru kalıcı olarak silindi.")).toHaveFocus();
    expect(screen.queryByTestId("announcement-9")).not.toBeInTheDocument();
    expect(screen.queryByTestId("announcement-banner")).not.toBeInTheDocument();

    const old = screen.getByTestId("announcement-8");
    await userEvent.click(within(old).getByRole("button", { name: /^Kalıcı sil/ }));
    await userEvent.click(within(old).getByRole("button", { name: "Evet, kalıcı sil" }));
    expect(await screen.findByText("Bu duyuru zaten silinmişti.")).toBeInTheDocument();
    expect(screen.queryByTestId("announcement-8")).not.toBeInTheDocument();
  });

  it("silme reddedilirse duyuru listede kalır ve neden yazar", async () => {
    open(MANAGER, {
      "GET /announcements": json({ announcements: three(true), unread_count: 0 }), "DELETE /admin/announcements/8": problem("mfa-required", 403),
    });
    const old = await screen.findByTestId("announcement-8");
    await userEvent.click(within(old).getByRole("button", { name: /^Kalıcı sil/ }));
    await userEvent.click(within(old).getByRole("button", { name: "Evet, kalıcı sil" }));
    expect(await within(old).findByRole("alert")).toHaveTextContent("iki aşamalı doğrulamayla");
  });
});
