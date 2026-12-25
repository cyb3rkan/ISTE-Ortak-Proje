/**
 * "Ne yapmalıyım?" — the everyday report says, in plain steps, what to do
 * for this kind of indicator. It follows the backend's level / evidence /
 * test-file flags only (no new thresholds) and is not in the SOC report.
 */
import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";

import { AnalystReport } from "@/components/report/AnalystReport";
import { EverydayReport } from "@/components/report/EverydayReport";
import type { EnrichmentDTO } from "@/types/api";

function result(iocType: string, level: string, extra: Partial<EnrichmentDTO["risk"]> = {}): EnrichmentDTO {
  return {
    ioc: "x", ioc_type: iocType,
    risk: { score: 80, level, reasons: [], ...extra },
    providers: [], mitre: [], meta: {},
  } as unknown as EnrichmentDTO;
}

function card(dto: EnrichmentDTO) {
  render(<MemoryRouter><EverydayReport result={dto} /></MemoryRouter>);
  return screen.getByRole("region", { name: "Ne yapmalıyım?" });
}

const steps = (el: HTMLElement) => within(el).getAllByRole("listitem").map((li) => li.textContent);

describe("Ne yapmalıyım? card", () => {
  it.each([
    ["email", /bağlantılara tıklama/],
    ["url", /Bu adrese girme/],
    ["domain", /Bu adrese girme/],
    ["ipv4", /şüpheli say/],
    ["sha256", /açma veya çalıştırma/],
  ])("gives %s-specific first steps for a dangerous result", (type, first) => {
    const el = card(result(type, "HIGH"));
    expect(within(el).getByTestId("action-verdict")).toHaveTextContent("Tehlikeli");
    expect(steps(el)[0]).toMatch(first);
    expect(steps(el).length).toBeGreaterThanOrEqual(3);
  });

  it("asks for care on a medium result", () => {
    const el = card(result("url", "MEDIUM"));
    expect(within(el).getByTestId("action-verdict")).toHaveTextContent("Dikkat");
    expect(steps(el)[0]).toMatch(/Emin olana kadar/);
  });

  it("does not call missing evidence safe", () => {
    const el = card(result("ipv4", "LOW", { evidence_status: "insufficient_data" }));
    expect(within(el).getByTestId("action-verdict")).toHaveTextContent("Bilinmiyor");
    expect(steps(el)[0]).toMatch(/güvenli kabul etme/i);
  });

  it("needs no action for a known test file", () => {
    const el = card(result("md5", "HIGH", { is_known_test_file: true } as Partial<EnrichmentDTO["risk"]>));
    expect(within(el).getByTestId("action-verdict")).toHaveTextContent("Test dosyası");
    expect(steps(el)[0]).toMatch(/Ek bir işlem gerekmez/);
  });

  it("tells a low result it can carry on only when the backend says there is no known threat", () => {
    const el = card(result("domain", "LOW", { no_known_threat: true }));
    expect(within(el).getByTestId("action-verdict")).toHaveTextContent("Bilinen bir tehdit yok");
    expect(steps(el)[0]).toMatch(/normal şekilde devam/);
  });

  it("stays careful on a low result without that answer (older results)", () => {
    const el = card(result("domain", "LOW"));
    expect(within(el).getByTestId("action-verdict")).toHaveTextContent("Belirgin tehdit yok");
    expect(steps(el).join(" ")).not.toMatch(/normal şekilde devam/);
  });

  it("is not part of the SOC report", () => {
    render(<MemoryRouter><AnalystReport result={result("url", "HIGH")} /></MemoryRouter>);
    expect(screen.queryByRole("region", { name: "Ne yapmalıyım?" })).not.toBeInTheDocument();
  });
});
