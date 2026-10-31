import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";

import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { ProviderResults } from "@/components/enrich/ProviderResults";
import { RiskSummaryCard } from "@/components/enrich/RiskSummaryCard";
import { MitreMatrix } from "@/components/mitre/MitreMatrix";
import { ScoreBreakdown } from "@/components/risk/ScoreBreakdown";
import type { EnrichmentDTO, RiskDTO } from "@/types/api";

// Mirrors the backend fixture for the Tor exit node case (185.220.101.1).
const TOR_RISK: RiskDTO = {
  score: 44,
  level: "MEDIUM",
  reasons: ["AbuseIPDB: 100% abuse confidence, 409 reports."],
  detection_confidence: 0.65,
  breakdown: { virustotal: 4, abuseipdb: 25, shodan: 0, otx: 15, greynoise: 0, zerobounce: 0 },
  evidence_status: "partial",
  provider_coverage: { queried: 5, responded: 4, failed: 1, not_found: 0 },
  unavailable_providers: ["Shodan"],
};

describe("ScoreBreakdown — reconciliation", () => {
  it("lists non-provider adjustments so the total equals the score", () => {
    const risk: RiskDTO = {
      score: 63,
      level: "HIGH",
      reasons: [],
      breakdown: { virustotal: 5, otx: 5 },
      score_adjustments: [
        { key: "phishing_fraud_category", label: "Provider kategorisi: phishing / fraud", points: 14 },
        { key: "url_score_floor", label: "URL deterministic floor", points: 39 },
      ],
    };
    render(<ScoreBreakdown risk={risk} />);
    expect(screen.getByText("Provider kategorisi: phishing / fraud")).toBeInTheDocument();
    expect(screen.getByText("+14 puan")).toBeInTheDocument();
    expect(screen.getByTestId("breakdown-total")).toHaveTextContent("63 puan");
    expect(screen.queryByTestId("breakdown-unexplained")).not.toBeInTheDocument();
  });

  it("shows provider-only sums that already match (Tor case: 25+15+4=44)", () => {
    render(<ScoreBreakdown risk={TOR_RISK} />);
    expect(screen.getByTestId("breakdown-total")).toHaveTextContent("44 puan");
    expect(screen.queryByTestId("breakdown-unexplained")).not.toBeInTheDocument();
  });

  it("flags an unexplained gap for legacy results instead of hiding it", () => {
    // Old example.com result: OTX 15 shown, score 35, no itemisation.
    const risk: RiskDTO = {
      score: 35,
      level: "MEDIUM",
      reasons: [],
      breakdown: { otx: 15 },
    };
    render(<ScoreBreakdown risk={risk} />);
    expect(screen.getByTestId("breakdown-unexplained")).toHaveTextContent("+20 puan");
  });
});

describe("RiskSummaryCard — evidence status", () => {
  it("never presents missing data as a clean LOW verdict", () => {
    const risk: RiskDTO = {
      score: 0,
      level: "LOW",
      reasons: [],
      detection_confidence: 0,
      evidence_status: "insufficient_data",
      provider_coverage: { queried: 0, responded: 0, failed: 0, not_found: 0 },
    };
    render(<RiskSummaryCard risk={risk} />);
    const banner = screen.getByTestId("evidence-status-banner");
    expect(banner).toHaveAttribute("role", "status");
    expect(banner).toHaveTextContent("Yetersiz veri");
    expect(banner).toHaveTextContent("güvenli olduğu anlamına gelmez");
  });

  it("names unavailable providers on partial coverage", () => {
    render(<RiskSummaryCard risk={TOR_RISK} />);
    const banner = screen.getByTestId("evidence-status-banner");
    expect(banner).toHaveTextContent("Kısmi kapsam");
    expect(banner).toHaveTextContent("4/5");
    expect(banner).toHaveTextContent("Shodan");
  });

  it("shows no banner for complete coverage", () => {
    render(<RiskSummaryCard risk={{ ...TOR_RISK, evidence_status: "complete", unavailable_providers: null }} />);
    expect(screen.queryByTestId("evidence-status-banner")).not.toBeInTheDocument();
  });
});

describe("MitreMatrix — evidence basis", () => {
  it("labels contextual techniques and shows the supporting evidence", () => {
    render(
      <MitreMatrix
        techniques={[{
          tactic: "Command and Control",
          technique_id: "T1090",
          technique_name: "Proxy",
          description: "Tor exit node.",
          basis: "contextual",
          evidence: "AbuseIPDB: Tor exit node.",
        }]}
      />,
    );
    expect(screen.getByText("Contextual")).toBeInTheDocument();
    expect(screen.getByText(/Evidence: AbuseIPDB: Tor exit node\./)).toBeInTheDocument();
    expect(screen.getByTestId("mitre-basis-note")).toBeInTheDocument();
  });
});

describe("ProviderResults — availability vs assessment", () => {
  it("explains that a provider error does not affect the score", () => {
    render(
      <ProviderResults
        providers={[{ name: "Shodan", status: "error", data_summary: {}, error: "HTTP 403" }]}
      />,
    );
    expect(screen.getByText("Erişilemedi")).toBeInTheDocument();
    expect(screen.getByText(/risk skorunu etkilemez/)).toBeInTheDocument();
  });
});

describe("BatchResultsTable — insufficient data", () => {
  it("marks rows without provider evidence", () => {
    const row: EnrichmentDTO = {
      ioc: "security@example.com",
      ioc_type: "email",
      risk: { score: 0, level: "LOW", reasons: [], evidence_status: "insufficient_data" },
      providers: [],
      mitre: [],
      meta: {},
    };
    render(
      <MemoryRouter>
        <BatchResultsTable results={[row]} errors={[]} />
      </MemoryRouter>,
    );
    const cell = screen.getByText("security@example.com").closest("tr")!;
    expect(within(cell).getByText("Yetersiz veri")).toBeInTheDocument();
  });
});

describe("AIAnalysisPanel — no duplicated recommendations", () => {
  it("hides legacy flat recommendations already shown as prioritized", async () => {
    const { AIAnalysisPanel } = await import("@/components/enrich/AIAnalysisPanel");
    const action = "Firewall, proxy ve EDR loglarında bu IP ile kurulan bağlantıları inceleyin.";
    render(
      <AIAnalysisPanel
        analysis={{
          summary: "AI analizi kullanılamadı.",
          key_findings: [],
          recommendations: [action, "Ek bağımsız öneri"],
          analyst_note: "",
          detection_confidence: 0.65,
          ai_confidence: 0,
          requires_human_review: false,
          why_malicious: [],
          why_benign: [],
          weak_signals: [],
          prioritized_recommendations: [{ action, priority: "high", rationale: "r" }],
          tags: [],
          confidence: 0,
        }}
      />,
    );
    expect(screen.getAllByText(action)).toHaveLength(1);
    expect(screen.getByText("Ek bağımsız öneri")).toBeInTheDocument();
  });
});
