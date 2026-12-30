import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";

import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { AIAnalysisPanel } from "@/components/enrich/AIAnalysisPanel";
import { EnrichmentResult } from "@/components/enrich/EnrichmentResult";
import { ProviderResults } from "@/components/enrich/ProviderResults";
import { RiskSummaryCard } from "@/components/enrich/RiskSummaryCard";
import { revealInvisible, summaryEntries, toDisplayString } from "@/lib/safeRender";
import type { AIAnalysisDTO, EnrichmentDTO, RiskDTO } from "@/types/api";

const RLO = String.fromCharCode(0x202e);
const ESC = String.fromCharCode(0x1b);

function analysis(overrides: Partial<AIAnalysisDTO> = {}): AIAnalysisDTO {
  return {
    summary: "Summary text.",
    key_findings: [],
    recommendations: [],
    analyst_note: "",
    detection_confidence: 0.6,
    ai_confidence: 0.7,
    requires_human_review: false,
    why_malicious: [],
    why_benign: [],
    weak_signals: [],
    prioritized_recommendations: [],
    tags: [],
    confidence: 0.7,
    audit_trail: null,
    ...overrides,
  };
}

function dto(overrides: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc: "203.0.113.7",
    ioc_type: "ipv4",
    risk: { score: 0, level: "LOW", reasons: [] },
    providers: [],
    mitre: [],
    meta: {},
    ...overrides,
  };
}

describe("AIAnalysisPanel — narrative source", () => {
  it("labels a model narrative as AI", () => {
    render(<AIAnalysisPanel analysis={analysis({ source: "ai" })} />);
    const badge = screen.getByTestId("ai-source-badge");
    expect(badge).toHaveAttribute("data-source", "ai");
    expect(badge).toHaveTextContent("Yapay zekâ");
    expect(screen.getByRole("heading", { name: "Yapay zekâ yorumu" })).toBeInTheDocument();
    expect(screen.getByText(/AI confidence/)).toBeInTheDocument();
  });

  it("labels the deterministic fallback and hides the meaningless AI confidence", () => {
    render(
      <AIAnalysisPanel analysis={analysis({ source: "deterministic", ai_confidence: 0 })} />,
    );
    expect(screen.getByTestId("ai-source-badge")).toHaveAttribute("data-source", "deterministic");
    expect(screen.getByRole("heading", { name: "Kural tabanlı özet" })).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/yapay zekâ/i);
    expect(screen.queryByText(/AI confidence/)).not.toBeInTheDocument();
    expect(screen.queryByTestId("ai-fallback-note")).not.toBeInTheDocument();
  });

  it("says when an AI call was made but its reply was not used", () => {
    render(
      <AIAnalysisPanel
        analysis={analysis({ source: "deterministic", audit_trail: { model: "m", latency_s: 1 } })}
      />,
    );
    expect(screen.getByTestId("ai-fallback-note")).toHaveTextContent(/kullanılmadı/);
  });

  it("does not label a narrative without a source (older backend) as AI", () => {
    render(<AIAnalysisPanel analysis={analysis()} />);
    expect(screen.queryByTestId("ai-source-badge")).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Yapay zekâ yorumu" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Analiz anlatısı" })).toBeInTheDocument();
    expect(screen.getByTestId("ai-source-unknown")).toHaveTextContent(/bildirilmedi/);
  });
});

describe("ProviderResults — what a provider did and did not report", () => {
  function valueOf(key: string): HTMLElement {
    const term = screen.getByText(key, { selector: "dt" });
    return term.nextElementSibling as HTMLElement;
  }

  it("keeps false, 0 and 'not reported' apart", async () => {
    render(
      <ProviderResults
        providers={[{
          name: "ZeroBounce",
          status: "success",
          data_summary: { free_email: false, domain_age_days: 0, catchall_domain: null },
        }]}
      />,
    );
    // Ayrıntılar başlangıçta kapalıdır ve kapalıyken DOM'da yoktur.
    expect(screen.queryByText("free_email", { selector: "dt" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Detayları göster/ }));
    expect(valueOf("free_email")).toHaveTextContent(/^false$/);
    expect(valueOf("domain_age_days")).toHaveTextContent(/^0$/);
    const unknown = valueOf("catchall_domain");
    expect(unknown).toHaveTextContent(/^—$/);
    expect(unknown).toHaveAttribute("title", expect.stringMatching(/bildirmedi/));
  });

  it("explains not_found as 'no record', not as clean and not as unreachable", () => {
    render(<ProviderResults providers={[{ name: "OTX", status: "not_found", data_summary: {} }]} />);
    expect(screen.getByText("Kayıt yok")).toBeInTheDocument();
    expect(screen.getByText(/temiz olduğu anlamına gelmez/)).toBeInTheDocument();
    expect(screen.queryByText("Erişilemedi")).not.toBeInTheDocument();
  });

  it("renders provider text as text, never as markup", async () => {
    const { container } = render(
      <ProviderResults
        providers={[{ name: "Shodan", status: "success", data_summary: { org: "<img src=x onerror=alert(1)>" } }]}
      />,
    );
    await userEvent.click(screen.getByRole("button", { name: /Detayları göster/ }));
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
  });
});

describe("RiskSummaryCard — evidence states", () => {
  const empty: RiskDTO = { score: 0, level: "LOW", reasons: [], evidence_status: "insufficient_data" };

  it("names the missing configuration instead of 'no answer' when nothing was queried", () => {
    render(
      <RiskSummaryCard
        risk={{ ...empty, provider_coverage: { queried: 0, responded: 0, failed: 0, not_found: 0 } }}
      />,
    );
    const banner = screen.getByTestId("evidence-status-banner");
    expect(banner).toHaveTextContent("Yetersiz veri");
    expect(banner).toHaveTextContent(/yapılandırılmış provider yok/);
    expect(banner).toHaveTextContent("güvenli olduğu anlamına gelmez");
  });

  it("names the providers that did not answer", () => {
    render(
      <RiskSummaryCard
        risk={{
          ...empty,
          provider_coverage: { queried: 2, responded: 0, failed: 2, not_found: 0 },
          unavailable_providers: ["VirusTotal", "Shodan"],
        }}
      />,
    );
    const banner = screen.getByTestId("evidence-status-banner");
    expect(banner).toHaveTextContent(/yanıt vermedi/);
    expect(banner).toHaveTextContent("VirusTotal, Shodan");
  });

  it("keeps 'no record' apart from a failure", () => {
    render(
      <RiskSummaryCard
        risk={{ ...empty, provider_coverage: { queried: 2, responded: 0, failed: 0, not_found: 2 } }}
      />,
    );
    const banner = screen.getByTestId("evidence-status-banner");
    expect(banner).toHaveTextContent(/kayıt bulamadı/);
    expect(banner).not.toHaveTextContent(/yanıt vermedi/);
  });

  it("states 'no evidence' — not 'clean' — for full coverage without findings", () => {
    render(
      <RiskSummaryCard
        risk={{
          score: 0,
          level: "LOW",
          reasons: [],
          evidence_status: "complete",
          evidence_strength: "none",
          provider_coverage: { queried: 3, responded: 3, failed: 0, not_found: 0 },
        }}
      />,
    );
    const note = screen.getByTestId("no-evidence-note");
    expect(note).toHaveTextContent(/3 provider/);
    expect(note).toHaveTextContent(/kanıt bulunamadı/);
    expect(note).toHaveTextContent(/temiz/);
    expect(screen.queryByTestId("evidence-status-banner")).not.toBeInTheDocument();
  });

  it.each([
    { evidence_status: "complete", evidence_strength: "weak" },
    { evidence_status: "partial", evidence_strength: "none" },
    { evidence_status: undefined, evidence_strength: "none" },
  ])("adds no 'no evidence' note for %o", (fields) => {
    render(<RiskSummaryCard risk={{ score: 10, level: "LOW", reasons: [], ...fields }} />);
    expect(screen.queryByTestId("no-evidence-note")).not.toBeInTheDocument();
  });
});

describe("BatchResultsTable — partial coverage", () => {
  it("flags rows whose result rests on part of the providers", () => {
    render(
      <MemoryRouter>
        <BatchResultsTable
          results={[dto({
            risk: {
              score: 30, level: "MEDIUM", reasons: [],
              evidence_status: "partial", unavailable_providers: ["Shodan"],
            },
          })]}
          errors={[]}
        />
      </MemoryRouter>,
    );
    const row = screen.getByText("203.0.113.7").closest("tr")!;
    const badge = within(row).getByText("Kısmi");
    expect(badge).toHaveAttribute("title", expect.stringContaining("Shodan"));
  });
});

describe("invisible and control characters", () => {
  it("revealInvisible turns bidi and control characters into visible markers", () => {
    expect(revealInvisible(`a${RLO}b${ESC}[2J`)).toBe("a[U+202E]b[U+001B][2J");
    expect(revealInvisible("plain text — ok")).toBe("plain text — ok");
  });

  it("toDisplayString and summaryEntries reveal them too", () => {
    expect(toDisplayString(`x${RLO}`)).toBe("x[U+202E]");
    expect(summaryEntries({ title: `t${ESC}` })).toEqual([{ key: "title", value: "t[U+001B]" }]);
  });

  it("an IOC cannot be visually reordered on screen", () => {
    const ioc = `http://evil.example/${RLO}fdp.exe`;
    const { container } = render(
      <MemoryRouter>
        <EnrichmentResult result={dto({ ioc, ioc_type: "url" })} />
      </MemoryRouter>,
    );
    expect(container.textContent).not.toContain(RLO);
    expect(screen.getByText("http://evil.example/[U+202E]fdp.exe")).toBeInTheDocument();
  });
});
