/**
 * SOC (analyst) report sections A–G: triage summary, source consensus,
 * detection, infrastructure, threat context, timeline and pivots. Each section
 * appears only when the server sent data for it; the everyday report gets none.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";

import type { AuthUser } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { AnalystReport } from "@/components/report/AnalystReport";
import { EverydayReport } from "@/components/report/EverydayReport";
import { triageNote } from "@/lib/socPivots";
import type { EnrichmentDTO } from "@/types/api";

const RICH: EnrichmentDTO = {
  ioc: "185.220.101.47",
  ioc_type: "ipv4",
  risk: {
    score: 44, level: "MEDIUM", reasons: ["AbuseIPDB: 100% abuse confidence, 2873 reports."], detection_confidence: 0.65,
    evidence_strength: "strong", breakdown: { virustotal: 4, abuseipdb: 25, otx: 15 }, evidence_status: "complete",
    provider_coverage: { queried: 5, responded: 5, failed: 0, not_found: 0 },
  },
  providers: [
    { name: "VirusTotal", status: "success", response_time_ms: 612, data_summary: { malicious_count: 14, suspicious_count: 3, harmless_count: 52, undetected_count: 25, total_engines: 94, reputation: -38, asn: 60729, as_owner: "Stiftung Erneuerbare Freiheit", country: "DE", tags: ["tor"], last_analysis_date: 1794304800 } },
    { name: "AbuseIPDB", status: "success", response_time_ms: 341, data_summary: { abuse_confidence_score: 100, total_reports: 2873, num_distinct_users: 412, country_code: "DE", usage_type: "Reserved", isp: "Stiftung Erneuerbare Freiheit", domain: "for-privacy.net", is_whitelisted: false, is_tor: true, last_reported_at: "2026-11-10T12:51:03+00:00", categories: [14, 18, 22] } },
    { name: "Shodan", status: "success", response_time_ms: 905, data_summary: { ports: [22, 9001], hostnames: ["tor-exit-47.for-privacy.net"], country_code: "DE", asn: "AS60729", vulns: ["CVE-2024-6387"], vulns_count: 1, last_update: "2026-11-08T03:12:44" } },
    { name: "AlienVault OTX", status: "success", response_time_ms: 488, data_summary: { pulse_count: 37, malware_families: ["Cobalt Strike"], industries: ["Finance"], tags: ["Tor"] } },
    { name: "GreyNoise", status: "success", response_time_ms: 233, data_summary: { classification: "malicious", noise: true, riot: false, name: "Tor exit node", tags: ["SSH Bruteforcer"], first_seen: "2025-03-02", last_seen: "2026-11-09" } },
  ],
  mitre: [{ technique_id: "T1090", technique_name: "Proxy", tactic: "Command and Control", basis: "contextual" }],
  ai_analysis: null,
  meta: { timestamp: "2026-11-10T14:02:11Z", from_cache: false, execution_time_ms: 2140, request_id: "req_7f3a9c21b8" },
};

function Where() {
  const location = useLocation();
  return <output data-testid="where">{`${location.pathname} ${JSON.stringify(location.state ?? null)}`}</output>;
}

function renderAnalyst(result: EnrichmentDTO = RICH) {
  return render(
    <MemoryRouter initialEntries={["/r"]}>
      <Routes>
        <Route path="/r" element={<AnalystReport result={result} />} />
        <Route path="/analyze" element={<Where />} />
      </Routes>
    </MemoryRouter>,
  );
}

const writeText = vi.fn(async (_text: string) => undefined);
beforeEach(() => {
  writeText.mockClear();
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
});

describe("SOC report sections", () => {
  it("renders sections A–G before MITRE, the risk breakdown, providers and AI", () => {
    const { container } = renderAnalyst();
    const titles = [...container.querySelectorAll("section h2")].map((h) => h.textContent?.trim());
    const order = ["Triaj özeti", "Kaynak mutabakatı", "Tespit ve itibar", "Altyapı profili", "Tehdit bağlamı", "Gözlem zaman çizelgesi", "Pivot ve araştırma"];
    expect(titles.slice(0, order.length)).toEqual(order);
    expect(titles.indexOf("Pivot ve araştırma")).toBeLessThan(titles.findIndex((t) => t?.startsWith("MITRE")));
  });

  it("A: leads with score, confidence, consensus, coverage, sightings and context badges", () => {
    renderAnalyst();
    const a = screen.getByRole("region", { name: "Triaj özeti" });
    const kpis = within(a).getByTestId("soc-summary");
    expect(kpis).toHaveTextContent("44/100");
    expect(kpis).toHaveTextContent("%65");
    expect(kpis).toHaveTextContent("3 / 5");
    expect(kpis).toHaveTextContent("tam (5/5)");
    expect(kpis).toHaveTextContent("GreyNoise");
    expect(a).toHaveTextContent("Tor çıkış düğümü");
    expect(a).toHaveTextContent("Internet scanner");
    expect(a).toHaveTextContent("req_7f3a9c21b8");
  });

  it("A: shows '—' for the first sighting when only scans and reports are dated", () => {
    const undated = { ...RICH, providers: RICH.providers.filter((p) => p.name !== "GreyNoise") };
    renderAnalyst(undated);
    const first = screen.getByText("İlk görülme", { selector: "[data-testid=soc-summary] *" }).parentElement!;
    expect(first).toHaveTextContent("İlk görülme—kaynak bildirmedi");
    expect(triageNote(undated)).toContain("- İlk görülme: — · Son aktivite: ");
    expect(triageNote(RICH)).toMatch(/- İlk görülme: \S.*\(GreyNoise\) · Son aktivite/);
  });

  it("B: one row per provider with its own verdict, latency and score points", () => {
    renderAnalyst();
    const rows = within(screen.getByRole("region", { name: "Kaynak mutabakatı" })).getAllByTestId("source-row");
    expect(rows.map((r) => [r.getAttribute("data-provider"), r.getAttribute("data-verdict")])).toEqual([
      ["VirusTotal", "malicious"], ["AbuseIPDB", "malicious"], ["Shodan", "context"], ["AlienVault OTX", "suspicious"], ["GreyNoise", "malicious"],
    ]);
    expect(rows[1]).toHaveTextContent("+25");
    expect(rows[0]).toHaveTextContent("612 ms");
  });

  it("C: shows the engine split and named abuse categories", () => {
    renderAnalyst();
    const c = screen.getByRole("region", { name: "Tespit ve itibar" });
    expect(within(c).getByRole("img", { name: "VirusTotal motor dağılımı: 14 malicious, 3 suspicious, 52 harmless, 25 undetected" })).toBeInTheDocument();
    expect(c).toHaveTextContent("Brute-Force");
    expect(c).toHaveTextContent("SSH");
  });

  it("D: merges infrastructure with agreement marks, ports and CVE links", () => {
    renderAnalyst();
    const d = screen.getByRole("region", { name: "Altyapı profili" });
    expect(d).toHaveTextContent("AS60729");
    expect(d).toHaveTextContent("2 kaynak aynı");
    expect(d).toHaveTextContent("Tor ORPort");
    const cve = within(d).getByRole("link", { name: /CVE-2024-6387/ });
    expect(cve).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2024-6387");
    expect(cve).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("E and F: threat context and the observation timeline", () => {
    renderAnalyst();
    const e = screen.getByRole("region", { name: "Tehdit bağlamı" });
    expect(e).toHaveTextContent("Cobalt Strike");
    expect(e).toHaveTextContent("Tor exit node");
    const f = screen.getByRole("region", { name: "Gözlem zaman çizelgesi" });
    expect(within(f).getAllByRole("listitem").map((li) => li.getAttribute("data-label"))).toEqual([
      "İlk görülme", "Shodan taraması", "Son görülme", "VirusTotal analizi", "Son abuse raporu", "Bu analiz",
    ]);
  });

  it("G: pivots open a new analysis, provider pages open safely, the triage note is copied", async () => {
    renderAnalyst();
    const g = screen.getByRole("region", { name: "Pivot ve araştırma" });
    const vt = within(g).getByRole("link", { name: /VirusTotal/ });
    expect(vt).toHaveAttribute("href", "https://www.virustotal.com/gui/ip-address/185.220.101.47");
    expect(vt).toHaveAttribute("target", "_blank");
    expect(vt).toHaveAttribute("rel", "noopener noreferrer");

    await userEvent.click(within(g).getByRole("button", { name: "Triaj notunu kopyala" }));
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText.mock.calls[0][0]).toContain("## IOC triajı: 185.220.101[.]47");

    await userEvent.click(within(g).getByRole("button", { name: "Defang kopyala" }));
    expect(writeText).toHaveBeenLastCalledWith("185.220.101[.]47");

    await userEvent.click(within(g).getByRole("button", { name: "Analiz et: tor-exit-47.for-privacy.net" }));
    expect(screen.getByTestId("where")).toHaveTextContent('/analyze {"intent":{"ioc":"tor-exit-47.for-privacy.net","autorun":true}}');
  });

  it.each<[string, AuthUser, number]>([
    ["SOC Ekip Üyesi", { username: "s", role: "analyst" }, 1],
    ["Yönetici", { username: "m", role: "admin", admin_level: "manager" }, 0],
    ["Sistem Yöneticisi", { username: "r", role: "admin", admin_level: "system" }, 0],
  ])("G: %s sees the analysis shortcut %#", (_label, user, count) => {
    render(
      <MemoryRouter>
        <AuthContext.Provider
          value={{
            status: "authenticated", user, login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
          }}
        >
          <AnalystReport result={RICH} />
        </AuthContext.Provider>
      </MemoryRouter>,
    );
    const g = screen.getByRole("region", { name: "Pivot ve araştırma" });
    expect(within(g).queryAllByRole("button", { name: "Analiz et: tor-exit-47.for-privacy.net" })).toHaveLength(count);
    expect(within(g).queryAllByText("Bu uygulamada analiz et")).toHaveLength(count);
    expect(within(g).getByRole("link", { name: /VirusTotal/ })).toBeInTheDocument();
  });

  it("leaves out sections the server sent no data for", () => {
    renderAnalyst({
      ...RICH,
      ioc: "user@example.com",
      ioc_type: "email",
      providers: [{ name: "ZeroBounce", status: "success", data_summary: { status: "valid" } }],
      mitre: [],
    });
    for (const gone of ["Tespit ve itibar", "Altyapı profili", "Tehdit bağlamı"]) {
      expect(screen.queryByRole("region", { name: gone })).not.toBeInTheDocument();
    }
    expect(screen.getByRole("region", { name: "Kaynak mutabakatı" })).toBeInTheDocument();
    const g = screen.getByRole("region", { name: "Pivot ve araştırma" });
    expect(within(g).queryAllByRole("link")).toHaveLength(0);
  });

  it("is not part of the everyday report", () => {
    render(
      <MemoryRouter>
        <EverydayReport result={RICH} />
      </MemoryRouter>,
    );
    for (const name of ["Kaynak mutabakatı", "Altyapı profili", "Pivot ve araştırma"]) {
      expect(screen.queryByRole("region", { name })).not.toBeInTheDocument();
    }
  });
});
