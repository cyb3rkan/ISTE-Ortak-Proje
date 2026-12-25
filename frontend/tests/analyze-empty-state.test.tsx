/**
 * Analysis page before the first result (spec 2026-11-10): type hint and
 * example chips in the form; recent analyses, sources and risk guide cards.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { EnrichForm } from "@/components/enrich/EnrichForm";
import { readAnalysisLog } from "@/lib/analysisLog";
import { pushRecent, readRecent } from "@/lib/recentAnalyses";
import { AnalyzePage } from "@/pages/AnalyzePage";

const TOR = JSON.parse(
  readFileSync(resolve(process.cwd(), "e2e/fixtures/scoring-dtos.json"), "utf-8"),
).tor;
const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "greynoise", "zerobounce"];
const fetchMock = vi.fn();

function json(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

/** VirusTotal and AbuseIPDB verified unless `verified` says otherwise. */
function routes(verified: readonly string[] = ["virustotal", "abuseipdb"]) {
  fetchMock.mockImplementation(async (url: string) => {
    if (String(url).includes("/me/provider-keys")) {
      return json({
        encryption_configured: true,
        keys: IDS.map((provider) => ({
          provider, name: provider, status: verified.includes(provider) ? "verified" : "not_configured",
          last4: null, updated_at: null, checked_at: null, server_key_configured: false,
        })),
      });
    }
    if (String(url).includes("/enrich")) return json(TOR);
    throw new Error(`unexpected request: ${String(url)}`);
  });
  vi.stubGlobal("fetch", fetchMock);
}

function renderPage() {
  const auth: AuthContextValue = {
    status: "authenticated",
    user: { username: "ayse", role: "analyst", email: "a@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
  };
  return render(
    <MemoryRouter initialEntries={["/analyze"]}>
      <AuthContext.Provider value={auth}>
        <AnalyzePage />
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

const enrichCalls = () => fetchMock.mock.calls.filter(([url]) => String(url).includes("/enrich"));

beforeEach(() => {
  sessionStorage.clear();
  fetchMock.mockReset();
});
afterEach(() => vi.unstubAllGlobals());

describe("analysis form helpers", () => {
  it("shows the detected type while typing, only for auto type", async () => {
    render(<EnrichForm onSubmit={vi.fn()} submitting={false} />);
    expect(screen.queryByTestId("detected-type")).not.toBeInTheDocument();
    await userEvent.type(screen.getByTestId("enrich-ioc"), "8.8.8.8");
    expect(screen.getByTestId("detected-type")).toHaveTextContent("Algılanan tür: IPv4");
    await userEvent.clear(screen.getByTestId("enrich-ioc"));
    await userEvent.type(screen.getByTestId("enrich-ioc"), "hello");
    expect(screen.getByTestId("detected-type")).toHaveTextContent("Tür tanınmadı");
    await userEvent.selectOptions(screen.getByTestId("enrich-ioc-type"), "domain");
    expect(screen.queryByTestId("detected-type")).not.toBeInTheDocument();
  });

  it("fills the input from an example without starting an analysis", async () => {
    const onSubmit = vi.fn();
    const onIocChange = vi.fn();
    render(<EnrichForm onSubmit={onSubmit} submitting={false} onIocChange={onIocChange} />);
    await userEvent.click(screen.getByRole("button", { name: "Örnek IOC: 44d88612fea8a8f36de82e1278abb02f" }));
    const input = screen.getByTestId("enrich-ioc");
    expect(input).toHaveValue("44d88612fea8a8f36de82e1278abb02f");
    expect(input).toHaveFocus();
    expect(onSubmit).not.toHaveBeenCalled();
    expect(onIocChange).toHaveBeenLastCalledWith("44d88612fea8a8f36de82e1278abb02f");
    expect(screen.getByTestId("detected-type")).toHaveTextContent("MD5");
  });

  it("offers one example per IOC group", () => {
    render(<EnrichForm onSubmit={vi.fn()} submitting={false} />);
    for (const value of ["8.8.8.8", "example.com", "https://example.com/login", "user@example.com"]) {
      expect(screen.getByRole("button", { name: `Örnek IOC: ${value}` })).toBeInTheDocument();
    }
  });

  it("disables the examples with the form", () => {
    render(<EnrichForm onSubmit={vi.fn()} submitting={false} disabled />);
    expect(screen.getByRole("button", { name: "Örnek IOC: 8.8.8.8" })).toBeDisabled();
  });
});

describe("sources card", () => {
  it("lists the providers for the detected type with the user's key state", async () => {
    routes();
    renderPage();
    const card = await screen.findByRole("region", { name: "Sorgulanacak kaynaklar" });
    await waitFor(() =>
      expect(within(card).getByTestId("source-virustotal")).toHaveTextContent("key doğrulandı"),
    );
    expect(within(card).getByTestId("source-shodan")).toHaveTextContent("key yok → atlanacak");
    expect(within(card).getByTestId("expected-coverage")).toHaveTextContent("2 / 5");
    expect(within(card).getByRole("link", { name: /API Key'lerim/ })).toHaveAttribute(
      "href",
      "/settings/api-keys",
    );

    await userEvent.type(screen.getByTestId("enrich-ioc"), "example.com");
    expect(within(card).getByRole("button", { name: "Domain" })).toHaveAttribute("aria-pressed", "true");
    expect(within(card).queryByTestId("source-abuseipdb")).not.toBeInTheDocument();
    expect(within(card).getByTestId("expected-coverage")).toHaveTextContent("1 / 3");

    await userEvent.click(within(card).getByRole("button", { name: "E-posta" }));
    expect(within(card).getByTestId("source-zerobounce")).toHaveTextContent("key yok → atlanacak");
    expect(within(card).getByTestId("expected-coverage")).toHaveTextContent("0 / 1");
  });

  it("drops the key link when every provider for the type is verified", async () => {
    routes(["virustotal", "otx"]);
    renderPage();
    const card = await screen.findByRole("region", { name: "Sorgulanacak kaynaklar" });
    await userEvent.click(within(card).getByRole("button", { name: "Hash" }));
    await waitFor(() => expect(within(card).getByTestId("expected-coverage")).toHaveTextContent("2 / 2"));
    expect(within(card).queryByRole("link", { name: /API Key'lerim/ })).not.toBeInTheDocument();
  });
});

describe("sources card without any verified key", () => {
  it("leaves the API Key'lerim link to the key gate", async () => {
    routes([]);
    renderPage();
    const card = await screen.findByRole("region", { name: "Sorgulanacak kaynaklar" });
    await waitFor(() => expect(within(card).getByTestId("expected-coverage")).toHaveTextContent("0 / 5"));
    expect(within(card).queryByRole("link", { name: /API Key'lerim/ })).not.toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: /API Key'lerim/ })).toHaveLength(1);
  });
});

describe("risk guide card", () => {
  it("lists levels from Kritik down to Düşük, then Bilinmiyor, with an action, collapsed until opened", async () => {
    routes();
    renderPage();
    const card = await screen.findByRole("region", { name: "Sonuç nasıl okunur" });
    const rows = within(card).getAllByTestId("risk-guide-row");
    expect(rows.map((r) => within(r).getByTestId("risk-guide-level").textContent)).toEqual([
      "Kritik", "Yüksek", "Orta", "Düşük", "Bilinmiyor",
    ]);
    expect(rows.map((r) => within(r).getByTestId("risk-guide-action").textContent)).toEqual([
      "Engelle", "İncele", "İzle", "İşlem yok", "Güvenli sayma",
    ]);
    rows.forEach((row) => expect(row).not.toHaveAttribute("open"));
    await userEvent.click(within(rows[1]).getByTestId("risk-guide-level"));
    expect(rows[1]).toHaveAttribute("open");
    expect(within(rows[1]).getByText(/Neden yüksek\?/)).toBeInTheDocument();
  });
});

describe("recent analyses card", () => {
  it("explains itself while empty", async () => {
    routes();
    renderPage();
    const card = await screen.findByRole("region", { name: "Son analizlerim" });
    expect(card).toHaveTextContent("yalnızca bu sekmede");
  });

  it("re-analyses a recent IOC from the cache and records each result", async () => {
    routes();
    pushRecent("ayse", { ioc: "185.220.101.1", iocType: "ipv4", level: "MEDIUM", score: 44, at: Date.now() - 120_000 });
    renderPage();
    const card = await screen.findByRole("region", { name: "Son analizlerim" });
    const item = within(card).getByRole("button", { name: "Yeniden analiz et: 185.220.101.1" });
    expect(item).toHaveTextContent("Orta");
    await waitFor(() => expect(item).toBeEnabled());
    await userEvent.click(item);

    await screen.findByTestId("verdict-sentence");
    expect(enrichCalls()).toHaveLength(1);
    expect(JSON.parse(String((enrichCalls()[0][1] as RequestInit).body))).toMatchObject({
      ioc: "185.220.101.1", ioc_type: "auto", use_cache: true,
    });
    expect(screen.queryByRole("region", { name: "Son analizlerim" })).not.toBeInTheDocument();
    expect(readRecent("ayse")[0]).toMatchObject({ ioc: TOR.ioc, level: TOR.risk.level, score: TOR.risk.score });
    // The Cache page's tab log records the analysis too (single analysis: no run).
    expect(readAnalysisLog("ayse").entries).toEqual([expect.objectContaining({ ioc: TOR.ioc, runId: null })]);
  });

  it("sends nothing while the key gate blocks analysis", async () => {
    routes([]);
    pushRecent("ayse", { ioc: "8.8.8.8", iocType: "ipv4", level: "LOW", score: 0, at: Date.now() });
    renderPage();
    const card = await screen.findByRole("region", { name: "Son analizlerim" });
    const item = within(card).getByRole("button", { name: "Yeniden analiz et: 8.8.8.8" });
    await waitFor(() => expect(screen.getByTestId("enrich-submit")).toBeDisabled());
    expect(item).toBeDisabled();
    await userEvent.click(item);
    expect(enrichCalls()).toHaveLength(0);
  });

  it("clears the list", async () => {
    routes();
    pushRecent("ayse", { ioc: "8.8.8.8", iocType: "ipv4", level: "LOW", score: 0, at: Date.now() });
    renderPage();
    const card = await screen.findByRole("region", { name: "Son analizlerim" });
    await userEvent.click(within(card).getByRole("button", { name: "Temizle" }));
    expect(within(card).queryByRole("button", { name: /Yeniden analiz et/ })).not.toBeInTheDocument();
    expect(readRecent("ayse")).toEqual([]);
  });
});
