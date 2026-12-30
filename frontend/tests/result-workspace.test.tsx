/**
 * Result workspace (designs A + D + E + G): verdict hero with a plain answer
 * sentence, AI side panel, analyst-only terminal view and single-key
 * shortcuts. The role-based report (ReportView) is still rendered inside it.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

import { ResultWorkspace } from "@/components/result/ResultWorkspace";
import { verdictSentence } from "@/components/result/verdictText";
import type { EnrichmentDTO } from "@/types/api";

const FIXTURES = JSON.parse(
  readFileSync(resolve(process.cwd(), "e2e/fixtures/scoring-dtos.json"), "utf-8"),
) as Record<"tor" | "email", EnrichmentDTO>;

const TOR = FIXTURES.tor;
const TOR_AI: EnrichmentDTO = {
  ...TOR,
  ai_analysis: { ...TOR.ai_analysis!, source: "ai", summary: "Bu IP bilinen bir Tor çıkış düğümü." },
};

function renderWorkspace(result: EnrichmentDTO, audience: "analyst" | "everyday" = "analyst") {
  return render(
    <MemoryRouter>
      <label htmlFor="other">Başka alan</label>
      <input id="other" />
      <ResultWorkspace result={result} audience={audience} accountRoleLabel="SOC Ekip Üyesi" />
    </MemoryRouter>,
  );
}

const writeText = vi.fn(async () => undefined);
beforeEach(() => {
  writeText.mockClear();
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
});
afterEach(() => vi.restoreAllMocks());

describe("verdictSentence", () => {
  it("uses the AI summary when the narrative comes from the AI", () => {
    expect(verdictSentence(TOR_AI)).toBe("Bu IP bilinen bir Tor çıkış düğümü.");
  });
  it("falls back to the first risk reason", () => {
    expect(verdictSentence(TOR)).toBe(TOR.risk.reasons[0]);
  });
  it("says so when there is nothing to say", () => {
    expect(verdictSentence({ ...TOR, ai_analysis: null, risk: { ...TOR.risk, reasons: [] } }))
      .toBe("Bu IOC için yeterli kanıt bulunamadı.");
  });
  it("is bounded", () => {
    const long = { ...TOR_AI, ai_analysis: { ...TOR_AI.ai_analysis!, summary: "x".repeat(500) } };
    expect(verdictSentence(long).length).toBeLessThanOrEqual(280);
  });
});

describe("ResultWorkspace", () => {
  it("leads with the verdict: indicator, level, score and the answer", () => {
    renderWorkspace(TOR_AI);
    const hero = screen.getByTestId("verdict-hero");
    expect(within(hero).getByText("185.220.101.1")).toBeInTheDocument();
    expect(hero).toHaveTextContent("Orta risk");
    expect(within(hero).getByRole("img", { name: "Risk skoru 44/100" })).toBeInTheDocument();
    expect(within(hero).getByTestId("verdict-sentence")).toHaveTextContent("Bu IP bilinen bir Tor çıkış düğümü.");
  });

  it("renders the role-based report without repeating the indicator or the role line", () => {
    renderWorkspace(TOR);
    const report = screen.getByTestId("analyst-report");
    expect(screen.queryByTestId("report-audience-notice")).not.toBeInTheDocument();
    expect(within(report).queryByRole("button", { name: "IOC Kopyala" })).not.toBeInTheDocument();
    expect(within(screen.getByTestId("shortcut-bar")).getByRole("button", { name: "IOC kopyala (C)" })).toBeInTheDocument();
  });

  it("does not repeat the indicator in the everyday summary either", () => {
    renderWorkspace(TOR, "everyday");
    const report = screen.getByTestId("everyday-report");
    expect(within(report).queryByRole("button", { name: "Kopyala" })).not.toBeInTheDocument();
    expect(within(report).queryByText("185.220.101.1")).not.toBeInTheDocument();
  });

  it("shows invisible characters of the indicator in the hero", () => {
    renderWorkspace({ ...TOR_AI, ioc: "evil\u202Eexample.com" });
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("evil[U+202E]example.com");
  });

  it("offers defang and the triage note to analysts only, from the hero", async () => {
    renderWorkspace(TOR);
    const bar = screen.getByTestId("shortcut-bar");
    await userEvent.click(within(bar).getByRole("button", { name: "Defang kopyala" }));
    expect(writeText).toHaveBeenLastCalledWith("185.220.101[.]1");
    await userEvent.click(within(bar).getByRole("button", { name: "Triaj notunu kopyala" }));
    expect(writeText).toHaveBeenLastCalledWith(expect.stringContaining("## IOC triajı: 185.220.101[.]1"));
  });

  it("keeps everyday users to a plain copy", () => {
    renderWorkspace(TOR, "everyday");
    const bar = screen.getByTestId("shortcut-bar");
    expect(within(bar).getByRole("button", { name: "IOC kopyala (C)" })).toBeInTheDocument();
    expect(within(bar).queryByRole("button", { name: "Defang kopyala" })).not.toBeInTheDocument();
    expect(within(bar).queryByRole("button", { name: "Triaj notunu kopyala" })).not.toBeInTheDocument();
  });

  it("shrinks the AI panel to one line when there is no AI narrative", async () => {
    renderWorkspace(TOR);
    expect(screen.queryByTestId("ai-side-panel")).not.toBeInTheDocument();
    const notice = screen.getByTestId("ai-slim-notice");
    expect(notice).toHaveTextContent("Yapay zekâ yorumu yok");
    await userEvent.click(within(notice).getByRole("button", { name: "Özet panelini aç" }));
    expect(screen.getByTestId("ai-side-panel")).toBeInTheDocument();
    expect(screen.queryByTestId("ai-slim-notice")).not.toBeInTheDocument();
  });

  it("lists the AI's prioritised steps in the side panel and closes it", async () => {
    renderWorkspace(TOR_AI);
    const panel = screen.getByTestId("ai-side-panel");
    const steps = within(panel).getAllByRole("listitem");
    expect(steps).toHaveLength(TOR.ai_analysis!.prioritized_recommendations.length);
    expect(steps[0]).toHaveTextContent(TOR.ai_analysis!.prioritized_recommendations[0].action);
    await userEvent.click(within(panel).getByRole("button", { name: "Paneli kapat" }));
    expect(screen.queryByTestId("ai-side-panel")).not.toBeInTheDocument();
    await userEvent.keyboard("i");
    expect(screen.getByTestId("ai-side-panel")).toBeInTheDocument();
  });

  it("keeps the summary but not the SOC steps in the side panel for everyday users", () => {
    renderWorkspace(TOR_AI, "everyday");
    const panel = screen.getByTestId("ai-side-panel");
    expect(panel).toHaveTextContent("Bu IP bilinen bir Tor çıkış düğümü.");
    expect(within(panel).queryByRole("list")).not.toBeInTheDocument();
    expect(panel).not.toHaveTextContent("Önerilen adımlar");
    for (const step of TOR.ai_analysis!.prioritized_recommendations) {
      expect(panel).not.toHaveTextContent(step.action);
    }
    expect(within(panel).getByTestId("ai-side-panel-actions-hint")).toHaveTextContent("Ne yapmalıyım?");
  });

  it("toggles the terminal view with T for analysts", async () => {
    renderWorkspace(TOR);
    expect(screen.queryByTestId("terminal-view")).not.toBeInTheDocument();
    await userEvent.keyboard("t");
    const term = screen.getByTestId("terminal-view");
    for (const provider of TOR.providers) {
      expect(term).toHaveTextContent(provider.name.toLowerCase());
    }
    await userEvent.keyboard("t");
    expect(screen.queryByTestId("terminal-view")).not.toBeInTheDocument();
  });

  it("never offers the terminal view in the everyday report", async () => {
    renderWorkspace(TOR, "everyday");
    await userEvent.keyboard("t");
    expect(screen.queryByTestId("terminal-view")).not.toBeInTheDocument();
    expect(screen.getByTestId("shortcut-bar")).not.toHaveTextContent("Terminal");
  });

  it("copies the indicator with C", async () => {
    renderWorkspace(TOR);
    await userEvent.keyboard("c");
    expect(writeText).toHaveBeenCalledWith("185.220.101.1");
  });

  it("ignores the letters while the user types in a field", async () => {
    renderWorkspace(TOR_AI);
    await userEvent.type(screen.getByLabelText("Başka alan"), "tci");
    expect(screen.getByLabelText("Başka alan")).toHaveValue("tci");
    expect(writeText).not.toHaveBeenCalled();
    expect(screen.queryByTestId("terminal-view")).not.toBeInTheDocument();
    expect(screen.getByTestId("ai-side-panel")).toBeInTheDocument();
  });
});
