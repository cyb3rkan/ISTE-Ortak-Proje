import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { AIAnalysisPanel } from "@/components/enrich/AIAnalysisPanel";
import type { AIAnalysisDTO } from "@/types/api";

function makeAnalysis(overrides: Partial<AIAnalysisDTO> = {}): AIAnalysisDTO {
  return {
    summary: "Likely malicious indicator.",
    key_findings: ["High abuse score"],
    recommendations: ["Block at the perimeter firewall"],
    analyst_note: "",
    detection_confidence: 0.8,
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

// AIAnalysisPanel UI text is localised (Turkish). Match either localisation.
// Note: JavaScript's /.../i flag does NOT case-fold the Turkish dotted İ
// to ASCII "i", so we accept both the capital and lowercase forms explicitly
// and also match on the always-lowercase "incelemesi" stem as a fallback.
const RE_HUMAN_REVIEW = /human review|[İi]nsan incelemesi|incelemesi/;
const RE_AUDIT_TOGGLE = /AI call metadata|AI çağrı metadata'?sı/i;

describe("AIAnalysisPanel", () => {
  it("shows the human-review banner when flagged", () => {
    render(
      <AIAnalysisPanel analysis={makeAnalysis({ requires_human_review: true })} />,
    );
    const banner = screen.getByTestId("human-review-banner");
    expect(banner).toBeInTheDocument();
    expect(banner).toHaveTextContent(RE_HUMAN_REVIEW);
  });

  it("does not show the banner when not flagged", () => {
    render(<AIAnalysisPanel analysis={makeAnalysis()} />);
    expect(screen.queryByTestId("human-review-banner")).not.toBeInTheDocument();
  });

  it("renders recommendations", () => {
    render(<AIAnalysisPanel analysis={makeAnalysis()} />);
    expect(
      screen.getByText("Block at the perimeter firewall"),
    ).toBeInTheDocument();
  });

  it("renders weak signals", () => {
    render(
      <AIAnalysisPanel
        analysis={makeAnalysis({
          weak_signals: [
            { message: "single source only", type: "single_source" },
          ],
        })}
      />,
    );
    expect(screen.getByText("single source only")).toBeInTheDocument();
  });

  it("renders prioritized recommendations with priority badges", () => {
    render(
      <AIAnalysisPanel
        analysis={makeAnalysis({
          prioritized_recommendations: [
            { action: "Isolate host", priority: "critical", rationale: "C2" },
          ],
        })}
      />,
    );
    expect(screen.getByText("Isolate host")).toBeInTheDocument();
    expect(screen.getByText("critical")).toBeInTheDocument();
  });

  it("does not execute a malicious HTML payload in AI output", () => {
    const { container } = render(
      <AIAnalysisPanel
        analysis={makeAnalysis({
          summary: "<script>alert('xss')</script> suspicious host",
          why_malicious: ["<img src=x onerror=alert(1)>"],
        })}
      />,
    );
    expect(screen.getByText(/suspicious host/i)).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
  });

  it("reveals audit-trail metadata only after the user expands it", async () => {
    render(
      <AIAnalysisPanel
        analysis={makeAnalysis({
          audit_trail: {
            model: "gpt-4o-mini",
            prompt_tokens: 100,
            completion_tokens: 200,
            latency_s: 1.5,
          },
        })}
      />,
    );
    // Collapsed by default.
    expect(screen.queryByText("gpt-4o-mini")).not.toBeInTheDocument();
    const toggle = screen.getByTestId("audit-trail-toggle");
    expect(toggle).toHaveTextContent(RE_AUDIT_TOGGLE);
    await userEvent.click(toggle);
    expect(screen.getByText("gpt-4o-mini")).toBeInTheDocument();
  });
  it("hides SOC recommendations from everyday users but keeps the explanation", () => {
    render(
      <AIAnalysisPanel
        audience="everyday"
        analysis={makeAnalysis({
          prioritized_recommendations: [
            { action: "Isolate host", priority: "critical", rationale: "C2" },
          ],
          why_malicious: ["Known C2 infrastructure"],
        })}
      />,
    );
    expect(screen.getByText("Likely malicious indicator.")).toBeInTheDocument();
    expect(screen.getByText("Known C2 infrastructure")).toBeInTheDocument();
    expect(screen.queryByText("Block at the perimeter firewall")).not.toBeInTheDocument();
    expect(screen.queryByText("Isolate host")).not.toBeInTheDocument();
    expect(screen.queryByText(/Önceliklendirilmiş öneriler/)).not.toBeInTheDocument();
  });
});
