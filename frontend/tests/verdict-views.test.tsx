/**
 * "Bilinmiyor" and "İnsan incelemesi gerekli" across the views (backend
 * fields risk.verdict / requires_human_review / no_known_threat, 2026-12-25).
 * A hash VirusTotal has never seen is not a green LOW anywhere; contradicting
 * sources ask for a person; "no known threat" is said only when the backend
 * says so.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import { RiskGuideCard } from "@/components/analyze/RiskGuideCard";
import { ResultWorkspace } from "@/components/result/ResultWorkspace";
import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { BatchSummary } from "@/components/batch/BatchSummary";
import { logAnalyses, readAnalysisLog } from "@/lib/analysisLog";
import { batchToCsv } from "@/lib/batchExport";
import { triageNote } from "@/lib/socPivots";
import { toStixBundle } from "@/lib/stix";
import type { EnrichmentDTO, RiskDTO } from "@/types/api";

const TOR = (JSON.parse(readFileSync(resolve(process.cwd(), "e2e/fixtures/scoring-dtos.json"), "utf-8")) as Record<string, EnrichmentDTO>).tor;

function withRisk(risk: Partial<RiskDTO>, extra: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return { ...TOR, ai_analysis: null, ...extra, risk: { ...TOR.risk, ...risk } as RiskDTO };
}

const HASH = "44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f";
/** Hash VirusTotal has no record of; OTX answered. */
const UNKNOWN_HASH = withRisk(
  {
    score: 5, level: "LOW", reasons: ["OTX: 1 threat pulse ile ilişkili."], detection_confidence: 0.08,
    breakdown: { virustotal: 0, abuseipdb: 0, shodan: 0, otx: 5, greynoise: 0, zerobounce: 0 },
    evidence_strength: "weak", evidence_status: "insufficient_data",
    provider_coverage: { queried: 2, responded: 1, failed: 0, not_found: 1 },
    verdict: "UNKNOWN", requires_human_review: false, no_known_threat: false,
    applied_floors: [], score_adjustments: [],
  },
  { ioc: HASH, ioc_type: "sha256" },
);
const URL_IOC = "https://www.example.org/page";
/** URL VirusTotal has no record of, as the backend sends it since 166b0a3 (no reasons, OTX answered). */
const UNKNOWN_URL = withRisk(
  {
    ...UNKNOWN_HASH.risk, score: 0, reasons: [], detection_confidence: 0.05, evidence_strength: "none", unavailable_providers: null, active_data_points: null,
    breakdown: { virustotal: 0, abuseipdb: 0, shodan: 0, otx: 0, crowdsec: 0, zerobounce: 0 },
  },
  {
    ioc: URL_IOC, ioc_type: "url", mitre: [],
    providers: [
      { name: "VirusTotal", status: "not_found", data_summary: {}, error: "not found", response_time_ms: 1 },
      { name: "AlienVault OTX", status: "success", data_summary: { pulse_count: 0 }, error: null, response_time_ms: 1 },
    ],
  },
);
/** VirusTotal malicious vs GreyNoise RIOT. */
const RIOT = withRisk({
  score: 4, level: "LOW",
  reasons: [
    "VirusTotal: 12/92 engine malicious olarak işaretledi.",
    "GreyNoise: IP, bilinen benign internet altyapısına ait (RIOT).",
    "Çelişkili kanıt: 12 VT engine malicious diyor, GreyNoise RIOT güvenilir diyor — insan incelemesi gerekli.",
  ],
  breakdown: { virustotal: 4, abuseipdb: 0, shodan: 0, otx: 0, greynoise: 0, zerobounce: 0 },
  evidence_strength: "weak", evidence_status: "complete",
  provider_coverage: { queried: 2, responded: 2, failed: 0, not_found: 0 },
  verdict: "LOW", requires_human_review: true, review_cause: "conflict", no_known_threat: false,
  applied_floors: [], score_adjustments: [],
});
/** Known internet scanner (Censys), as the everyday view sends it: reasons stripped, cause in review_cause. */
const SCANNER = withRisk({
  score: 4, level: "LOW", reasons: [],
  breakdown: { virustotal: 4, abuseipdb: 0, shodan: 0, otx: 0, greynoise: 0, zerobounce: 0 },
  evidence_status: "complete",
  verdict: "LOW", requires_human_review: true, review_cause: "scanner", no_known_threat: false,
  applied_floors: [], score_adjustments: [],
});
const CLEAN = withRisk({
  score: 0, level: "LOW", reasons: ["VirusTotal: 0/92 engine malicious olarak işaretledi."],
  evidence_status: "complete", verdict: "LOW", requires_human_review: false, no_known_threat: true,
  breakdown: { virustotal: 0 }, applied_floors: [], score_adjustments: [],
});
const LOW_OLD = withRisk({
  score: 0, level: "LOW", reasons: ["VirusTotal: 0/92 engine malicious olarak işaretledi."],
  evidence_status: "complete", breakdown: { virustotal: 0 }, applied_floors: [], score_adjustments: [],
});
const FLOOR = withRisk({
  score: 60, level: "HIGH", verdict: "HIGH", evidence_status: "complete",
  breakdown: { virustotal: 4, abuseipdb: 0, shodan: 0, otx: 0, greynoise: 0, zerobounce: 0 },
  applied_floors: ["network_vt_floor"],
  score_adjustments: [{ key: "network_vt_floor", label: "IP/domain evidence floor (VirusTotal detection sayısı)", points: 56 }],
});

function renderWorkspace(result: EnrichmentDTO, audience: "analyst" | "everyday") {
  return render(
    <MemoryRouter>
      <ResultWorkspace result={result} audience={audience} />
    </MemoryRouter>,
  );
}

beforeEach(() => sessionStorage.clear());
afterEach(() => sessionStorage.clear());

describe("unknown verdict", () => {
  it("is 'Bilinmiyor' for everyday users, never a green 'no threat'", () => {
    renderWorkspace(UNKNOWN_HASH, "everyday");
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("Bilinmiyor");
    expect(screen.getByTestId("action-verdict")).toHaveTextContent("Bilinmiyor");
    const report = screen.getByTestId("everyday-report");
    expect(report).toHaveTextContent("Risk level: UNKNOWN");
    expect(report).not.toHaveTextContent("Risk level: LOW");
    expect(report).not.toHaveTextContent("Bilinen bir tehdit yok");
    expect(report).not.toHaveTextContent("normal şekilde devam");
    expect(report).not.toHaveTextContent(/hiçbir (kaynak|provider)/i);
  });

  it("is UNKNOWN in the SOC triage summary", () => {
    renderWorkspace(UNKNOWN_HASH, "analyst");
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("Bilinmiyor");
    expect(within(screen.getByTestId("soc-summary")).getByText("UNKNOWN")).toBeInTheDocument();
  });

  it("is UNKNOWN in the CSV, the dashboard log and the triage note", () => {
    const csv = batchToCsv([UNKNOWN_HASH], []).split(/\r?\n/);
    const header = csv[0].split(",");
    const row = csv[1].split(",");
    expect(row[header.indexOf("risk_level")]).toBe("UNKNOWN");
    expect(row[header.indexOf("evidence_status")]).toBe("insufficient_data");
    logAnalyses("ayse", [UNKNOWN_HASH]);
    expect(readAnalysisLog("ayse").entries[0].level).toBe("UNKNOWN");
    expect(triageNote(UNKNOWN_HASH)).toContain("(UNKNOWN)");
  });

  it("is UNKNOWN in the batch table and summary", () => {
    render(
      <MemoryRouter>
        <BatchSummary summary={{ total: 2, succeeded: 2, failed: 0 }} results={[UNKNOWN_HASH, CLEAN]} />
        <table><tbody><tr><td>ayraç</td></tr></tbody></table>
        <BatchResultsTable results={[UNKNOWN_HASH]} errors={[]} />
      </MemoryRouter>,
    );
    expect(screen.getByRole("img", { name: /Risk dağılımı/ })).toHaveAccessibleName("Risk dağılımı: Düşük 1, Bilinmiyor 1");
    const row = screen.getAllByRole("row").find((r) => r.textContent?.includes(HASH.slice(0, 12)))!;
    expect(row).toHaveTextContent("UNKNOWN");
    expect(row).not.toHaveTextContent(/\bLOW\b/);
  });
});

describe("a URL without a VirusTotal record", () => {
  it.each(["everyday", "analyst"] as const)("is unknown in the %s report and never called a hash", (audience) => {
    const { container } = renderWorkspace(UNKNOWN_URL, audience);
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("Bilinmiyor");
    expect(container).not.toHaveTextContent(/\bhash\b/i);
    expect(container).not.toHaveTextContent(/hiçbir (kaynak|provider)|Bilinen bir tehdit yok|● Düşük risk/i);
  });

  it("says that one source answered and one has no record", () => {
    renderWorkspace(UNKNOWN_URL, "analyst");
    expect(screen.getByTestId("evidence-status-banner")).toHaveTextContent(
      "1 provider yanıt verdi ama karar için yeterli kanıt yok; 1 provider kayıt bulamadı",
    );
  });

  it("is UNKNOWN in the batch table, summary, exports, log and triage note", () => {
    render(
      <MemoryRouter>
        <BatchSummary summary={{ total: 1, succeeded: 1, failed: 0 }} results={[UNKNOWN_URL]} />
        <BatchResultsTable results={[UNKNOWN_URL]} errors={[]} />
      </MemoryRouter>,
    );
    expect(screen.getByRole("img", { name: "Risk dağılımı: Bilinmiyor 1" })).toBeInTheDocument();
    const row = screen.getAllByRole("row").find((r) => r.textContent?.includes("example.org"))!;
    expect(row).toHaveTextContent("UNKNOWN");
    expect(row).toHaveTextContent("Yetersiz veri");
    expect(row).not.toHaveTextContent(/\bLOW\b/);

    expect(batchToCsv([UNKNOWN_URL], []).split(/\r?\n/)[1]).toContain(`${URL_IOC},url,UNKNOWN,0,0.05,insufficient_data`);
    expect(JSON.stringify(toStixBundle([UNKNOWN_URL]))).toContain("risk-unknown");
    logAnalyses("ayse", [UNKNOWN_URL]);
    expect(readAnalysisLog("ayse").entries[0].level).toBe("UNKNOWN");
    expect(triageNote(UNKNOWN_URL)).toContain("0/100 (UNKNOWN)");
  });

  it("shows OTX without pulses as 'Kayıt yok' in the SOC table and the triage note", () => {
    renderWorkspace(UNKNOWN_URL, "analyst");
    const otx = screen.getAllByTestId("source-row").find((r) => r.getAttribute("data-provider") === "AlienVault OTX")!;
    expect(otx).toHaveTextContent("Kayıt yok");
    expect(otx).not.toHaveTextContent("Temiz");
    expect(triageNote(UNKNOWN_URL)).toContain("AlienVault OTX: Kayıt yok — 0 pulse");
  });

  it("is an example in the guide that explains 'Bilinmiyor'", () => {
    render(<RiskGuideCard />);
    expect(screen.getByText(/VirusTotal'da kaydı olmayan bir hash veya URL/)).toBeInTheDocument();
  });
});

describe("human review", () => {
  it("leads the everyday answer when sources contradict each other", () => {
    renderWorkspace(RIOT, "everyday");
    expect(screen.getByTestId("action-verdict")).toHaveTextContent("İnsan incelemesi gerekli");
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("İnsan incelemesi gerekli");
    expect(screen.getByTestId("everyday-report")).not.toHaveTextContent("Bilinen bir tehdit yok");
  });

  it("says the sources contradict each other in the RIOT case", () => {
    renderWorkspace(withRisk({ ...RIOT.risk, reasons: [] }), "everyday");
    expect(screen.getByTestId("everyday-report")).toHaveTextContent(/birbiriyle çelişiyor/);
  });

  it("does not claim a contradiction on older results without review_cause", () => {
    renderWorkspace(withRisk({ ...RIOT.risk, reasons: [], review_cause: undefined }), "everyday");
    const report = screen.getByTestId("everyday-report");
    expect(screen.getByTestId("action-verdict")).toHaveTextContent("İnsan incelemesi gerekli");
    expect(report).not.toHaveTextContent(/çelişiyor/);
    expect(report).not.toHaveTextContent(/güvenilir diyor/);
  });

  it("names a known internet scanner instead of a contradiction", () => {
    renderWorkspace(SCANNER, "everyday");
    const report = screen.getByTestId("everyday-report");
    expect(screen.getByTestId("action-verdict")).toHaveTextContent("İnsan incelemesi gerekli");
    expect(report).toHaveTextContent(/bilinen bir internet tarayıcısına ait/);
    expect(report).not.toHaveTextContent(/çelişiyor/);
    expect(report).not.toHaveTextContent("Bilinen bir tehdit yok");
  });

  it("is flagged for analysts and in the CSV from the scorer's flag alone", () => {
    renderWorkspace(RIOT, "analyst");
    expect(screen.getByTestId("verdict-hero")).toHaveTextContent("İnsan incelemesi gerekli");
    const csv = batchToCsv([RIOT], []).split(/\r?\n/);
    expect(csv[1].split(",")[csv[0].split(",").indexOf("requires_human_review")]).toBe("yes");
  });
});

describe("no known threat", () => {
  it("is said only when the backend says so", () => {
    const { unmount } = renderWorkspace(CLEAN, "everyday");
    expect(screen.getByTestId("action-verdict")).toHaveTextContent("Bilinen bir tehdit yok");
    expect(screen.getByTestId("everyday-report")).toHaveTextContent("normal şekilde devam");
    unmount();
    renderWorkspace(LOW_OLD, "everyday");
    expect(screen.getByTestId("action-verdict")).not.toHaveTextContent("Bilinen bir tehdit yok");
    expect(screen.getByTestId("everyday-report")).not.toHaveTextContent("normal şekilde devam");
  });
});

describe("network floor", () => {
  it("names the IP/domain VirusTotal floor for analysts", () => {
    renderWorkspace(FLOOR, "analyst");
    expect(screen.getByTestId("analyst-report")).toHaveTextContent("IP/domain VirusTotal floor");
  });
});
