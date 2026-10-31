import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { MitreMatrix } from "@/components/mitre/MitreMatrix";
import type { MitreTechniqueDTO } from "@/types/api";

const TECHNIQUES: MitreTechniqueDTO[] = [
  {
    tactic: "Initial Access",
    technique_id: "T1190",
    technique_name: "Exploit Public-Facing Application",
    description: "Adversaries may exploit a weakness.",
  },
  {
    tactic: "Initial Access",
    technique_id: "T1566.001",
    technique_name: "Spearphishing Attachment",
    description: "<script>alert('xss')</script> delivered via crafted email",
  },
  {
    tactic: "Execution",
    technique_id: "T1059",
    technique_name: "Command and Scripting Interpreter",
    description: null,
  },
];

describe("MitreMatrix", () => {
  it("groups techniques by tactic", () => {
    render(<MitreMatrix techniques={TECHNIQUES} />);
    expect(screen.getByText("Initial Access")).toBeInTheDocument();
    expect(screen.getByText("Execution")).toBeInTheDocument();
  });

  it("renders an empty state when there are no techniques", () => {
    render(<MitreMatrix techniques={[]} />);
    // Locale-tolerant: either English or Turkish empty-state copy is fine,
    // as long as the testid wrapper is present.
    const empty = screen.getByTestId("mitre-empty");
    expect(empty).toBeInTheDocument();
    expect(empty).toHaveTextContent(
      /No ATT&CK techniques mapped|MITRE ATT&CK technique bulunamadı/i,
    );
  });

  it("builds safe external links with noopener noreferrer", () => {
    render(<MitreMatrix techniques={TECHNIQUES} />);
    const link = screen.getByRole("link", { name: "T1190" });
    expect(link).toHaveAttribute(
      "href",
      "https://attack.mitre.org/techniques/T1190/",
    );
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("maps a sub-technique id to the correct URL path", () => {
    render(<MitreMatrix techniques={TECHNIQUES} />);
    const link = screen.getByRole("link", { name: "T1566.001" });
    expect(link).toHaveAttribute(
      "href",
      "https://attack.mitre.org/techniques/T1566/001/",
    );
  });

  it("renders a script payload in the description as inert text", () => {
    const { container } = render(<MitreMatrix techniques={TECHNIQUES} />);
    expect(
      screen.getByText(/delivered via crafted email/i),
    ).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
  });
});
