/**
 * Cache page (approved draft: story flow + capped refresh bars).
 * Server numbers come from GET /cache; the tab's hit rate and refresh times
 * come from the tab-scoped analysis log; clearing is admin-only and confirmed.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { analysisLogKey } from "@/lib/analysisLog";
import type { LogEntry } from "@/lib/analysisLog";
import { CachePage } from "@/pages/CachePage";

const HOUR = 3_600_000;
const STATS = { entries: 1284, size_bytes: 19_503_513, ttl_hours: 24 };
const fetchMock = vi.fn();

function entry(ioc: string, ageHours: number, fromCache = false, runId: string | null = null): LogEntry {
  return { ioc, fromCache, writtenAt: Date.now() - ageHours * HOUR, level: "HIGH", runId, runAt: runId ? Date.now() - 3 * HOUR : null };
}

function seedLog(entries: LogEntry[], counts = { analyses: entries.length, hits: entries.filter((e) => e.fromCache).length, saved: 0 }) {
  sessionStorage.setItem(analysisLogKey("ayse"), JSON.stringify({ counts, entries }));
}

function renderPage(role = "analyst", adminLevel?: string) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    if (String(url).includes("/cache") && init?.method === "DELETE") {
      return new Response(JSON.stringify({ cleared: true, removed_entries: 1284, message: "Cache cleared." }), { status: 200, headers: { "content-type": "application/json" } });
    }
    return new Response(JSON.stringify(STATS), { status: 200, headers: { "content-type": "application/json" } });
  });
  vi.stubGlobal("fetch", fetchMock);
  const auth: AuthContextValue = {
    status: "authenticated", user: { username: "ayse", role, admin_level: adminLevel, email: "a@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
  };
  return render(
    <MemoryRouter>
      <AuthContext.Provider value={auth}>
        <CachePage />
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  sessionStorage.clear();
  fetchMock.mockReset();
});
afterEach(() => vi.unstubAllGlobals());

describe("server tiles and explanation", () => {
  it("shows entries, size, TTL and average entry size — no hit/miss tiles", async () => {
    renderPage();
    const tiles = await screen.findByTestId("cache-tiles");
    expect(tiles).toHaveTextContent("1.284");
    expect(tiles).toHaveTextContent("18.60 MB"); // shared formatBytes: two decimals for MB
    expect(tiles).toHaveTextContent("24 saat");
    expect(tiles).toHaveTextContent("14.8 KB");
    expect(tiles).not.toHaveTextContent(/Hit|Miss/);
    expect(screen.getByRole("region", { name: "Cache nasıl çalışır?" })).toHaveTextContent("Son 24 saatte aynı IOC");
  });
});

describe("this tab's analyses", () => {
  it("shows the cache hit rate and the provider queries saved", async () => {
    seedLog([entry("a.example", 1, true), entry("b.example", 2)], { analyses: 5, hits: 2, saved: 6 });
    renderPage();
    const card = await screen.findByRole("region", { name: "Bu sekmedeki analizlerin" });
    expect(card).toHaveTextContent("%40");
    expect(card).toHaveTextContent("2 / 5 analiz cache'ten geldi");
    expect(card).toHaveTextContent("≈ 6 provider sorgusu");
  });

  it("explains itself before the first analysis", async () => {
    renderPage();
    const card = await screen.findByRole("region", { name: "Bu sekmedeki analizlerin" });
    expect(card).toHaveTextContent("Henüz analiz yok");
  });
});

describe("refresh window", () => {
  it("draws 24 hourly bars, caps tall ones and leaves out expired entries", async () => {
    // 2.5 h old → 21.5 h left: well inside bin 21 (not on a bin edge, which would drift by milliseconds).
    const batch = Array.from({ length: 30 }, (_, i) => entry(`10.0.0.${i}`, 2.5, false, "run-1"));
    seedLog([...batch, entry("soon.example", 23.5), entry("expired.example", 25)]);
    renderPage();
    const window = await screen.findByRole("region", { name: /24 saatlik pencere/ });
    const bins = within(window).getAllByTestId("refresh-bin");
    expect(bins).toHaveLength(24);
    expect(bins[21]).toHaveAttribute("data-count", "30");
    expect(bins[21]).toHaveAttribute("data-capped", "true");
    expect(bins[0]).toHaveAttribute("data-count", "1");
    expect(bins[0]).toHaveAttribute("data-capped", "false");
    const total = bins.reduce((n, b) => n + Number(b.getAttribute("data-count")), 0);
    expect(total).toBe(31); // the expired one is not shown
    expect(within(window).getByRole("img")).toHaveAccessibleName(/31 IOC/);
  });
});

describe("refresh order list", () => {
  it("collapses a batch into one row and shows the nearest single analyses first", async () => {
    const batch = Array.from({ length: 30 }, (_, i) => entry(`10.0.0.${i}`, 3, false, "run-1"));
    const singles = [0.5, 10, 20, 22, 23].map((age, i) => entry(`s${i}.example`, age, i % 2 === 0));
    seedLog([...batch, ...singles]);
    renderPage();
    const list = await screen.findByRole("region", { name: "Yenilenme sırası" });
    expect(within(list).getAllByTestId("refresh-row").map((r) => r.getAttribute("data-kind"))).toEqual([
      "single", "single", "single", "run",
    ]);
    expect(within(list).getByText("30 IOC")).toBeInTheDocument();
    expect(within(list).getAllByTestId("refresh-row")[0]).toHaveTextContent("s4.example");

    await userEvent.click(within(list).getByRole("button", { name: "+2 daha göster" }));
    expect(within(list).getAllByTestId("refresh-row").filter((r) => r.getAttribute("data-kind") === "single")).toHaveLength(5);

    await userEvent.click(within(list).getByRole("button", { name: "Toplu analizdeki 30 IOC'yi göster" }));
    expect(within(list).getByText("10.0.0.29")).toBeInTheDocument();
  });
});

describe("clearing the cache", () => {
  it("is not offered to non-admins", async () => {
    renderPage("analyst");
    await screen.findByTestId("cache-tiles");
    expect(screen.queryByRole("region", { name: /Yönetici/ })).not.toBeInTheDocument();
  });

  it("needs the typed confirmation, then clears and reloads the numbers", async () => {
    renderPage("admin", "system");
    const zone = await screen.findByRole("region", { name: /Yönetici/ });
    const button = within(zone).getByRole("button", { name: "Cache'i temizle" });
    expect(button).toBeDisabled();
    await userEvent.type(within(zone).getByLabelText(/Onay için TEMİZLE yaz/), "temizle");
    expect(button).toBeEnabled();
    await userEvent.click(button);

    expect(await within(zone).findByRole("status")).toHaveTextContent("1.284 kayıt silindi");
    const del = fetchMock.mock.calls.find(([, init]) => (init as RequestInit | undefined)?.method === "DELETE");
    expect(String(del?.[0])).toMatch(/\/cache\?confirm=true$/);
    await waitFor(() => expect(fetchMock.mock.calls.filter(([u, i]) => String(u).includes("/cache") && !(i as RequestInit | undefined)?.method?.match(/DELETE/))).toHaveLength(2));
  });
});
