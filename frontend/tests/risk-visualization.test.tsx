import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { RiskSummaryCard } from "@/components/enrich/RiskSummaryCard";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { ScoreBreakdown } from "@/components/risk/ScoreBreakdown";
import type { RiskDTO } from "@/types/api";

describe("RiskLevelBadge", () => {
  it.each(["LOW", "MEDIUM", "HIGH", "CRITICAL"])(
    "renders the %s level",
    (level) => {
      render(<RiskLevelBadge level={level} />);
      expect(screen.getByText(level)).toBeInTheDocument();
    },
  );

  it("normalizes an unknown level to UNKNOWN", () => {
    render(<RiskLevelBadge level="bogus" />);
    expect(screen.getByText("UNKNOWN")).toBeInTheDocument();
  });
});

describe("RiskSummaryCard", () => {
  it("renders the score and shows detection confidence", () => {
    const risk: RiskDTO = {
      score: 72,
      level: "HIGH",
      reasons: ["VT flagged 5/70"],
      detection_confidence: 0.85,
      active_data_points: ["virustotal.malicious"],
    };
    render(<RiskSummaryCard risk={risk} />);
    expect(screen.getByText("72")).toBeInTheDocument();
    expect(screen.getByText("HIGH")).toBeInTheDocument();
    // Confidence bar shows the percentage.
    expect(screen.getByText("85%")).toBeInTheDocument();
    expect(screen.getByRole("progressbar")).toHaveAttribute(
      "aria-valuenow",
      "85",
    );
  });
});

describe("ScoreBreakdown", () => {
  it("falls back gracefully when no data points exist", () => {
    const risk: RiskDTO = {
      score: 0,
      level: "LOW",
      reasons: [],
      active_data_points: [],
    };
    render(<ScoreBreakdown risk={risk} />);
    // Locale-tolerant: rely on the testid wrapper instead of the localised
    // copy. The contract is "a hint that detailed breakdown isn't available".
    const placeholder = screen.getByTestId("breakdown-unavailable");
    expect(placeholder).toBeInTheDocument();
    expect(placeholder).toHaveTextContent(
      /breakdown is not available|breakdown bilgisi mevcut değil/i,
    );
  });

  it("groups active data points by provider (fallback mode)", () => {
    const risk: RiskDTO = {
      score: 50,
      level: "MEDIUM",
      reasons: [],
      active_data_points: ["virustotal.malicious", "virustotal.suspicious"],
    };
    render(<ScoreBreakdown risk={risk} />);
    expect(screen.getByText("virustotal")).toBeInTheDocument();
    expect(screen.getByText("malicious")).toBeInTheDocument();
    expect(screen.getByText("suspicious")).toBeInTheDocument();
  });

  it("renders the numeric breakdown when the backend supplies one", () => {
    const risk: RiskDTO = {
      score: 72,
      level: "HIGH",
      reasons: [],
      active_data_points: ["virustotal.malicious"],
      breakdown: { virustotal: 40, abuseipdb: 32, shodan: 0 },
    };
    render(<ScoreBreakdown risk={risk} />);
    // Numeric contributions are shown as point values. The unit may be
    // English ("pts") or Turkish ("puan") — match either.
    expect(screen.getByText(/^40\s*(pts|puan)$/i)).toBeInTheDocument();
    expect(screen.getByText(/^32\s*(pts|puan)$/i)).toBeInTheDocument();
    // Provider labels are humanised.
    expect(screen.getByText("VirusTotal")).toBeInTheDocument();
    expect(screen.getByText("AbuseIPDB")).toBeInTheDocument();
    // Each contribution has an accessible progressbar.
    expect(screen.getAllByRole("progressbar").length).toBeGreaterThanOrEqual(2);
  });

  it("falls back to signal grouping when breakdown has only zeros", () => {
    const risk: RiskDTO = {
      score: 0,
      level: "LOW",
      reasons: [],
      active_data_points: ["greynoise.classification"],
      breakdown: { virustotal: 0, abuseipdb: 0 },
    };
    render(<ScoreBreakdown risk={risk} />);
    // No positive numeric contribution -> fallback signal view.
    expect(screen.getByText("greynoise")).toBeInTheDocument();
    expect(screen.getByText("classification")).toBeInTheDocument();
  });
});

describe("RiskSummaryCard — EICAR + evidence_strength", () => {
  it("renders the known test-file banner when is_known_test_file is true", () => {
    const risk: RiskDTO = {
      score: 90,
      level: "CRITICAL",
      reasons: ["EICAR test-file recognised."],
      detection_confidence: 0.95,
      is_known_test_file: true,
      test_file_family: "EICAR",
      operational_risk_note:
        "Bu EICAR anti-malware test dosyasıdır. Tasarım gereği güvenlidir.",
      evidence_strength: "very_strong",
    };
    render(<RiskSummaryCard risk={risk} />);

    const banner = screen.getByTestId("known-test-file-banner");
    expect(banner).toBeInTheDocument();
    expect(banner.textContent).toMatch(/EICAR/);
    // Operational note (Turkish "safe by design") rendered as plain text.
    expect(banner.textContent).toMatch(/güvenli/i);
  });

  it("renders the evidence_strength badge for strong evidence", () => {
    const risk: RiskDTO = {
      score: 90,
      level: "CRITICAL",
      reasons: [],
      detection_confidence: 0.85,
      evidence_strength: "very_strong",
    };
    render(<RiskSummaryCard risk={risk} />);
    const badge = screen.getByTestId("evidence-strength-banner");
    expect(badge).toBeInTheDocument();
    expect(badge.getAttribute("data-strength")).toBe("very_strong");
    // Localised label: "Güçlü doğrulanmış malicious reputation kanıtı."
    expect(badge.textContent).toMatch(/güçlü/i);
  });

  it("hides evidence_strength badge when value is missing or none", () => {
    const risk: RiskDTO = {
      score: 5,
      level: "LOW",
      reasons: [],
      detection_confidence: 0.05,
      evidence_strength: "none",
    };
    render(<RiskSummaryCard risk={risk} />);
    expect(
      screen.queryByTestId("evidence-strength-banner"),
    ).not.toBeInTheDocument();
  });

  it("does not introduce any dangerouslySetInnerHTML for the new banners", () => {
    const risk: RiskDTO = {
      score: 90,
      level: "CRITICAL",
      reasons: ["<img src=x onerror=alert(1)>"],
      detection_confidence: 0.95,
      is_known_test_file: true,
      test_file_family: "EICAR",
      operational_risk_note:
        "<script>alert(1)</script> safe-by-design test sample.",
      evidence_strength: "very_strong",
    };
    const { container } = render(<RiskSummaryCard risk={risk} />);
    // No injected script element from the operational note string.
    expect(container.querySelector("script")).toBeNull();
    // The "<script>" text appears as escaped text content, not as a node.
    expect(container.textContent).toContain("<script>alert(1)</script>");
  });
});

describe("RiskSummaryCard — URL pattern + category signals", () => {
  it("renders URL pattern badges with human-readable labels", () => {
    const risk: RiskDTO = {
      score: 65,
      level: "HIGH",
      reasons: ["IP-based shell-script URL"],
      detection_confidence: 0.7,
      url_pattern_signals: [
        "ip_based_url",
        "non_standard_port",
        "script_payload",
        "suspicious_path",
      ],
    };
    render(<RiskSummaryCard risk={risk} />);
    const container = screen.getByTestId("url-pattern-signals");
    expect(container).toBeInTheDocument();
    const badges = screen.getAllByTestId("url-pattern-badge");
    expect(badges).toHaveLength(4);
    expect(badges.map((b) => b.getAttribute("data-token"))).toEqual([
      "ip_based_url",
      "non_standard_port",
      "script_payload",
      "suspicious_path",
    ]);
    expect(container.textContent).toContain("IP-based URL");
    expect(container.textContent).toContain("Script payload");
  });

  it("renders provider category badges with mapped labels", () => {
    const risk: RiskDTO = {
      score: 70,
      level: "HIGH",
      reasons: [],
      detection_confidence: 0.7,
      suspicious_categories: ["known infection source", "malware"],
    };
    render(<RiskSummaryCard risk={risk} />);
    expect(screen.getByTestId("suspicious-categories")).toBeInTheDocument();
    const badges = screen.getAllByTestId("suspicious-category-badge");
    expect(badges).toHaveLength(2);
    expect(badges[0].textContent).toBe("Known infection source");
    expect(badges[1].textContent).toBe("Malware");
  });

  it("hides URL pattern section when signals are missing or empty", () => {
    const risk: RiskDTO = {
      score: 5,
      level: "LOW",
      reasons: [],
      detection_confidence: 0.05,
    };
    render(<RiskSummaryCard risk={risk} />);
    expect(
      screen.queryByTestId("url-pattern-signals"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("suspicious-categories"),
    ).not.toBeInTheDocument();
  });

  it("renders calibration note + applied floors when present", () => {
    const risk: RiskDTO = {
      score: 55,
      level: "MEDIUM",
      reasons: ["phishing/fraud category corroborated"],
      detection_confidence: 0.65,
      calibration_note:
        "Final score 55/100, provider katkılarının toplamı (10 puan) üzerine deterministic scoring kuralları uygulanarak hesaplanmıştır.",
      applied_floors: [
        "phishing_fraud_plus_vt_floor",
        "phishing_fraud_category",
        "otx_pulses_corroboration",
      ],
    };
    render(<RiskSummaryCard risk={risk} />);
    const note = screen.getByTestId("calibration-note");
    expect(note).toBeInTheDocument();
    expect(note.textContent).toMatch(/deterministic scoring/i);
    const floors = screen.getByTestId("applied-floors");
    expect(floors).toBeInTheDocument();
    const badges = screen.getAllByTestId("applied-floor-badge");
    expect(badges).toHaveLength(3);
    expect(badges[0].textContent).toBe("Phishing/fraud + VT floor");
    expect(badges[1].textContent).toBe("Category: phishing / fraud");
    expect(badges[2].textContent).toBe("OTX pulse corroboration");
  });

  it("hides calibration note + applied floors when missing", () => {
    const risk: RiskDTO = {
      score: 5,
      level: "LOW",
      reasons: [],
      detection_confidence: 0.05,
    };
    render(<RiskSummaryCard risk={risk} />);
    expect(screen.queryByTestId("calibration-note")).not.toBeInTheDocument();
    expect(screen.queryByTestId("applied-floors")).not.toBeInTheDocument();
  });

  it("escapes XSS payloads inside URL signal / category tokens", () => {
    const risk: RiskDTO = {
      score: 65,
      level: "HIGH",
      reasons: [],
      detection_confidence: 0.7,
      url_pattern_signals: ["<script>alert(1)</script>"],
      suspicious_categories: ["<img src=x onerror=alert(1)>"],
    };
    const { container } = render(<RiskSummaryCard risk={risk} />);
    // No HTML execution from token contents.
    expect(container.querySelector("script")).toBeNull();
    expect(
      container.querySelector("img[src='x'][onerror]"),
    ).toBeNull();
    // The literal text appears as escaped content.
    expect(container.textContent).toContain("<script>alert(1)</script>");
    expect(container.textContent).toContain(
      "<img src=x onerror=alert(1)>",
    );
  });
});
