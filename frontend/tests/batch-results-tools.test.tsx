/**
 * Batch results (spec 2026-11-10): risk distribution bar, row selection +
 * copy, CSV / JSON download (built in the browser), retry of failed items
 * merged into the current results.
 */
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { BatchSummary } from "@/components/batch/BatchSummary";
import { readAnalysisLog } from "@/lib/analysisLog";
import { BatchAnalyzePage } from "@/pages/BatchAnalyzePage";
import type { BatchErrorItem, EnrichmentDTO } from "@/types/api";

const api = vi.hoisted(() => ({ enrichBatch: vi.fn(), enrichSingle: vi.fn() }));
const download = vi.hoisted(() => ({ downloadTextFile: vi.fn() }));
vi.mock("@/hooks/useProviderKeyStatus", () => ({
  useProviderKeyStatus: () => ({ state: { kind: "not-applicable" }, canAnalyze: true, reload: () => {} }),
}));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  enrichBatch: api.enrichBatch,
  enrichSingle: api.enrichSingle,
}));
vi.mock("@/lib/download", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/download")>()),
  downloadTextFile: download.downloadTextFile,
}));

function makeResult(ioc: string, score: number, level: string): EnrichmentDTO {
  return {
    ioc,
    ioc_type: "ipv4",
    risk: { score, level, reasons: [] },
    providers: [],
    mitre: [],
    meta: {},
  } as unknown as EnrichmentDTO;
}

const RESULTS = [makeResult("9.9.9.9", 90, "CRITICAL"), makeResult("1.1.1.1", 10, "LOW")];
const ERRORS: Array<BatchErrorItem & Record<string, unknown>> = [
  { ioc: "bad-ioc", error_type: "validation_error", message: "Invalid IOC." },
  { ioc: "8.8.8.8", error_type: "deadline_exceeded", message: "Timed out." },
];

function renderTable(props: Partial<React.ComponentProps<typeof BatchResultsTable>> = {}) {
  return render(
    <MemoryRouter>
      <BatchResultsTable results={RESULTS} errors={ERRORS} {...props} />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  api.enrichBatch.mockReset();
  download.downloadTextFile.mockReset();
});

describe("risk distribution", () => {
  it("shows one bar with a count per level and the failures", () => {
    render(
      <BatchSummary
        summary={{ total: 4, success: 3, failed: 1 }}
        results={[makeResult("a", 90, "CRITICAL"), makeResult("b", 85, "CRITICAL"), makeResult("c", 5, "LOW")]}
      />,
    );
    const bar = screen.getByRole("img", { name: /Risk dağılımı/ });
    expect(bar).toHaveAccessibleName("Risk dağılımı: Kritik 2, Düşük 1, Başarısız 1");
    const legend = screen.getByTestId("risk-distribution-legend");
    expect(legend).toHaveTextContent("Kritik 2");
    expect(legend).not.toHaveTextContent("Yüksek");
  });
});

describe("selection and copy", () => {
  it("copies the selected IOCs, one per line", async () => {
    const user = userEvent.setup();
    renderTable();
    const copy = screen.getByRole("button", { name: "Seçilenleri kopyala (0)" });
    expect(copy).toBeDisabled();
    await user.click(screen.getByRole("checkbox", { name: "9.9.9.9 seç" }));
    await user.click(screen.getByRole("checkbox", { name: "1.1.1.1 seç" }));
    await user.click(screen.getByRole("button", { name: "Seçilenleri kopyala (2)" }));
    expect(await navigator.clipboard.readText()).toBe("9.9.9.9\n1.1.1.1");
    expect(screen.getByTestId("batch-action-status")).toHaveTextContent("2 IOC kopyalandı");
  });

  it("selects every visible row from the header", async () => {
    const user = userEvent.setup();
    renderTable();
    await user.click(screen.getByRole("button", { name: "Kritik" }));
    await user.click(screen.getByRole("checkbox", { name: "Görünen sonuçların tümünü seç" }));
    expect(screen.getByRole("button", { name: "Seçilenleri kopyala (1)" })).toBeEnabled();
  });

  it("reports a clipboard failure instead of failing silently", async () => {
    const user = userEvent.setup();
    renderTable();
    vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(new Error("denied"));
    await user.click(screen.getByRole("checkbox", { name: "9.9.9.9 seç" }));
    await user.click(screen.getByRole("button", { name: "Seçilenleri kopyala (1)" }));
    expect(await screen.findByTestId("batch-action-status")).toHaveTextContent("Kopyalanamadı");
  });
});

describe("downloads", () => {
  it("builds a CSV with results and failures", async () => {
    renderTable();
    await userEvent.click(screen.getByRole("button", { name: "CSV indir" }));
    const [name, content, mime] = download.downloadTextFile.mock.calls[0];
    expect(name).toMatch(/^toplu-analiz-\d{8}-\d{4}\.csv$/);
    expect(mime).toBe("text/csv");
    expect(content).toContain("9.9.9.9,ipv4,CRITICAL,90");
    expect(content).toContain("8.8.8.8,,,,,,,,,,deadline_exceeded,Timed out.");
  });

  it("offers JSON only when allowed (analyst view)", async () => {
    renderTable();
    expect(screen.queryByRole("button", { name: "JSON indir" })).not.toBeInTheDocument();
    cleanup();
    renderTable({ allowJson: true, summary: { total: 4 } });
    await userEvent.click(screen.getByRole("button", { name: "JSON indir" }));
    const [name, content, mime] = download.downloadTextFile.mock.calls[0];
    expect(name).toMatch(/\.json$/);
    expect(mime).toBe("application/json");
    expect(JSON.parse(content)).toMatchObject({ summary: { total: 4 }, results: [{ ioc: "9.9.9.9" }, { ioc: "1.1.1.1" }] });
  });
});

describe("retry failed items", () => {
  it("retries only failures that can succeed", async () => {
    const onRetry = vi.fn();
    renderTable({ onRetry });
    await userEvent.click(screen.getByRole("button", { name: "Başarısızları yeniden dene (1)" }));
    expect(onRetry).toHaveBeenCalledWith(["8.8.8.8"]);
  });

  it("offers no retry when every failure is a validation error", () => {
    renderTable({ onRetry: vi.fn(), errors: [ERRORS[0]] });
    expect(screen.queryByRole("button", { name: /yeniden dene/ })).not.toBeInTheDocument();
  });

  it("merges the retried results into the page", async () => {
    api.enrichBatch
      .mockResolvedValueOnce({
        results: RESULTS,
        errors: ERRORS,
        summary: { total: 4, unique: 4, success: 2, failed: 2, duplicates_removed: 0 },
      })
      .mockResolvedValueOnce({
        results: [makeResult("8.8.8.8", 44, "MEDIUM")],
        errors: [],
        summary: { total: 1, unique: 1, success: 1, failed: 0, duplicates_removed: 0 },
      });
    const auth: AuthContextValue = {
      status: "authenticated", user: { username: "u", role: "analyst" },
      login: async () => undefined, logout: async () => undefined, getAccessToken: () => null,
    };
    render(
      <AuthContext.Provider value={auth}>
        <MemoryRouter>
          <BatchAnalyzePage />
        </MemoryRouter>
      </AuthContext.Provider>,
    );
    await userEvent.type(screen.getByRole("textbox"), "9.9.9.9{Enter}1.1.1.1{Enter}8.8.8.8{Enter}bad-ioc");
    await userEvent.selectOptions(screen.getByLabelText(/^Tür$/), "ipv4");
    await userEvent.click(screen.getByTestId("batch-submit"));
    await userEvent.click(await screen.findByRole("button", { name: "Başarısızları yeniden dene (1)" }));

    await waitFor(() => expect(api.enrichBatch).toHaveBeenCalledTimes(2));
    expect(api.enrichBatch.mock.calls[1][0]).toEqual({ iocs: ["8.8.8.8"], ioc_type: "ipv4", use_cache: true });
    const table = await screen.findByRole("table");
    await waitFor(() => expect(within(table).getByText("8.8.8.8")).toBeInTheDocument());
    expect(within(table).getAllByRole("row")).toHaveLength(4); // header + 3 results
    expect(screen.getByText(/Başarısız kayıtlar \(1\)/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /yeniden dene/ })).not.toBeInTheDocument();

    // Cache page tab log: all three results, one batch run (the retry joins it).
    const { entries, counts } = readAnalysisLog("u");
    expect(entries.map((e) => e.ioc).sort()).toEqual(["1.1.1.1", "8.8.8.8", "9.9.9.9"]);
    expect(new Set(entries.map((e) => e.runId)).size).toBe(1);
    expect(entries[0].runId).not.toBeNull();
    expect(counts.analyses).toBe(3);
  });
});
