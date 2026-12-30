/**
 * After a result the analysis form shrinks to one search row (UI improvements
 * 2026-12-25, item 1): the verdict starts right under it. Type, report and
 * cache move into an "Seçenekler" menu; the example chips and the page lead
 * go away. Before the first result the full form is unchanged.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { EnrichForm } from "@/components/enrich/EnrichForm";
import { AnalyzePage } from "@/pages/AnalyzePage";

const TOR = JSON.parse(readFileSync(resolve(process.cwd(), "e2e/fixtures/scoring-dtos.json"), "utf-8")).tor;
const IDS = ["virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce"];
const fetchMock = vi.fn();
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });

beforeEach(() => {
  sessionStorage.clear();
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (url: string) => {
    if (String(url).includes("/me/provider-keys")) {
      return json({
        encryption_configured: true,
        keys: IDS.map((provider) => ({
          provider, name: provider, status: provider === "virustotal" ? "verified" : "not_configured",
          last4: null, updated_at: null, checked_at: null, server_key_configured: false,
        })),
      });
    }
    if (String(url).includes("/enrich")) return json(TOR);
    throw new Error(`unexpected request: ${String(url)}`);
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe("compact analysis form", () => {
  it("keeps only the search row and hides the options until asked", async () => {
    render(<EnrichForm onSubmit={vi.fn()} submitting={false} compact initialIoc="8.8.8.8" />);
    expect(screen.getByTestId("enrich-ioc")).toHaveValue("8.8.8.8");
    expect(screen.getByTestId("enrich-submit")).toBeInTheDocument();
    expect(screen.queryByText("Örnekle dene:")).not.toBeInTheDocument();
    const toggle = screen.getByRole("button", { name: /Seçenekler/ });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByLabelText("Tür")).not.toBeInTheDocument();
    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByLabelText("Tür")).toBeInTheDocument();
    expect(screen.queryByLabelText("Rapor kaydet")).not.toBeInTheDocument();
    expect(screen.getByTestId("report-note")).toHaveTextContent("JSON rapor");
    expect(screen.getByLabelText("Cache kullan")).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(toggle).toHaveFocus();
  });

  it("sends the chosen options and marks that they differ from the defaults", async () => {
    const onSubmit = vi.fn();
    render(<EnrichForm onSubmit={onSubmit} submitting={false} compact initialIoc="8.8.8.8" />);
    await userEvent.click(screen.getByRole("button", { name: /Seçenekler/ }));
    await userEvent.click(screen.getByLabelText("Cache kullan"));
    await userEvent.selectOptions(screen.getByLabelText("Tür"), "ipv4");
    expect(screen.getByRole("button", { name: /Seçenekler/ })).toHaveAccessibleName("Seçenekler (değiştirildi)");
    await userEvent.click(screen.getByTestId("enrich-submit"));
    expect(onSubmit).toHaveBeenCalledWith({ ioc: "8.8.8.8", ioc_type: "ipv4", use_cache: false });
  });

  it("closes the options when clicking outside", async () => {
    render(<><EnrichForm onSubmit={vi.fn()} submitting={false} compact /><p>dışarı</p></>);
    const toggle = screen.getByRole("button", { name: /Seçenekler/ });
    await userEvent.click(toggle);
    await userEvent.click(screen.getByText("dışarı"));
    expect(toggle).toHaveAttribute("aria-expanded", "false");
  });
});

describe("analysis page after a result", () => {
  function renderPage() {
    const auth: AuthContextValue = {
      status: "authenticated",
      user: { username: "ayse", role: "analyst", email: "a@example.com", email_verified: true },
      login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
    };
    return render(
      <MemoryRouter initialEntries={["/analyze"]}>
        <AuthContext.Provider value={auth}><AnalyzePage /></AuthContext.Provider>
      </MemoryRouter>,
    );
  }

  it("shows the full form first, then shrinks it and keeps the indicator", async () => {
    renderPage();
    expect(screen.getByText("Örnekle dene:")).toBeInTheDocument();
    expect(screen.getByTestId("analyze-lead")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("enrich-submit")).toBeEnabled());
    await userEvent.type(screen.getByTestId("enrich-ioc"), TOR.ioc);
    await userEvent.click(screen.getByTestId("enrich-submit"));
    await screen.findByTestId("verdict-hero");
    expect(screen.queryByText("Örnekle dene:")).not.toBeInTheDocument();
    expect(screen.queryByTestId("analyze-lead")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: "IOC Analizi" })).toBeInTheDocument();
    expect(screen.getByTestId("enrich-ioc")).toHaveValue(TOR.ioc);
    expect(screen.getByRole("button", { name: /Seçenekler/ })).toBeInTheDocument();
  });
});
