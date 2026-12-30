/**
 * CrowdSec in place of GreyNoise (docs/tr/providers/crowdsec-api-contract.md):
 * Turkish reputation, background noise kept apart from the verdict, the
 * monthly quota, the batch query notice, the key steps — and saved reports
 * that still hold GreyNoise results.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import type { ProviderKey } from "@/auth/providerKeysApi";
import { AuthContext } from "@/auth/useAuth";
import { BatchForm } from "@/components/batch/BatchForm";
import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { ReportView } from "@/components/report/ReportView";
import type { ReportAudience } from "@/components/report/reportAudience";
import { CompletionNotice } from "@/components/result/CompletionNotice";
import type { ProviderKeyGateState } from "@/hooks/useProviderKeyStatus";
import { batchToJson } from "@/lib/batchExport";
import { listProgress, rowCompletion } from "@/lib/completion";
import { crowdsecQueryCount, reputationLabel } from "@/lib/crowdsec";
import { contextBadges, infraFacts, mergedTags, sourceRows, threatContext, timelineEvents } from "@/lib/socSignals";
import { ApiKeysPage } from "@/pages/ApiKeysPage";
import { ReportPage } from "@/pages/ReportPage";
import type { CompletionDTO, EnrichmentDTO, ProviderCompletionDTO, ProviderResultDTO } from "@/types/api";

const CS: Record<string, unknown> = {
  reputation: "malicious", confidence: "high", background_noise: "high", background_noise_score: 10,
  scores_overall: { aggressiveness: 5, threat: 2, trust: 4, anomaly: 0, total: 4 },
  behaviors: [{ name: "http:scan", label: "HTTP Scan" }, { name: "ssh:bruteforce", label: null }],
  false_positives: [], classifications: [{ name: "proxy:vpn", label: "VPN" }],
  first_seen: "2026-05-28T16:00:00+00:00", last_seen: "2026-12-15T05:45:00+00:00",
  proxy_or_vpn: null, as_name: "Example Hosting", as_num: 64500, country: "FR",
};
const GN = {
  classification: "malicious", noise: true, riot: false, name: "Tor exit node", tags: ["SSH Bruteforcer"],
  first_seen: "2025-03-02", last_seen: "2026-11-09", asn: "AS60729", organization: "Example Org", country_code: "DE",
};
const QUOTA: ProviderCompletionDTO = {
  name: "CrowdSec", state: "failed", reason: "monthly_quota", retry_after_seconds: null, attempts: 0, max_attempts: 3,
};
const QUOTA_ONLY: CompletionDTO = { state: "failed", retryable: false, retry_after_seconds: null, providers: [QUOTA] };

const provider = (name: string, data_summary: Record<string, unknown>, status = "success"): ProviderResultDTO => ({
  name, status, data_summary, error: null, response_time_ms: 100,
});

function dto(providers: ProviderResultDTO[], over: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc: "203.0.113.7", ioc_type: "ipv4",
    risk: { score: 10, level: "LOW", verdict: "LOW", reasons: [], breakdown: { crowdsec: 10 }, evidence_status: "complete" },
    providers, mitre: [], ai_analysis: null, meta: { timestamp: "2026-12-28T10:00:00Z" }, report_id: null, ...over,
  };
}
const withQuota = (completion: CompletionDTO = QUOTA_ONLY) =>
  dto([provider("VirusTotal", { malicious_count: 0, total_engines: 90 }), provider("CrowdSec", {}, "rate_limited")], { completion });
const cs = (over: Record<string, unknown> = {}) => dto([provider("CrowdSec", { ...CS, ...over })]);

function renderReport(result: EnrichmentDTO, audience: ReportAudience) {
  return render(<MemoryRouter><ReportView result={result} audience={audience} /></MemoryRouter>);
}
function auth(role: string): AuthContextValue {
  return {
    status: "authenticated", user: { username: "u", role, email: "u@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => "t",
  };
}
function stubFetch(body: unknown) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), {
    status: 200, headers: { "content-type": "application/json" },
  })));
}
afterEach(() => vi.unstubAllGlobals());

describe("reputation in Turkish", () => {
  it.each([
    ["malicious", "Zararlı"], ["suspicious", "Şüpheli"], ["known", "Biliniyor"],
    ["safe", "Güvenli"], ["benign", "Zararsız"], ["unknown", "Bilinmiyor"],
  ])("%s → %s in both views", (value, label) => {
    expect(reputationLabel(value)).toBe(label);
    const { unmount } = renderReport(cs({ reputation: value }), "everyday");
    expect(screen.getByTestId("provider-card")).toHaveTextContent(`CrowdSec itibarı: ${label}`);
    unmount();
    renderReport(cs({ reputation: value }), "analyst");
    expect(screen.getByTestId("crowdsec-context")).toHaveTextContent(`İtibar${label}`);
  });

  it("shows an undocumented value as it came and ignores a number (VirusTotal's reputation)", () => {
    expect(reputationLabel("constructor")).toBe("constructor");
    expect(reputationLabel(-38)).toBeNull();
  });
});

describe("SOC signals", () => {
  it("reads each reputation as that source's verdict", () => {
    const verdict = (over: Record<string, unknown>) => sourceRows(cs(over))[0].verdict;
    expect(verdict({})).toBe("malicious");
    expect(verdict({ reputation: "suspicious" })).toBe("suspicious");
    expect(verdict({ reputation: "known" })).toBe("context");
    expect(verdict({ reputation: "unknown" })).toBe("no_data");
    expect(verdict({ reputation: "safe" })).toBe("clean");
    expect(verdict({ reputation: "benign" })).toBe("clean");
  });

  it("lets a known harmless service win over the reputation, like the backend", () => {
    const r = cs({ false_positives: [{ name: "seo_crawler", label: "SEO crawler" }] });
    expect(sourceRows(r)[0]).toMatchObject({ verdict: "clean", points: 10 });
    expect(contextBadges(r).map((b) => b.label)).toContain("CrowdSec: bilinen zararsız servis");
    expect(contextBadges(r).some((b) => b.tone === "danger")).toBe(false);
  });

  it("never turns background noise into a finding", () => {
    const r = cs({ reputation: "unknown", classifications: [] });
    expect(sourceRows(r)[0]).toMatchObject({ verdict: "no_data", indicator: "itibar: Bilinmiyor · arka plan gürültüsü: Yüksek" });
    expect(contextBadges(r)).toEqual([{ label: "Arka plan gürültüsü: Yüksek", tone: "info" }]);
  });

  it("fills the timeline, infrastructure, tags and context", () => {
    const r = cs();
    expect(timelineEvents(r).filter((e) => e.source === "CrowdSec").map((e) => e.label)).toEqual(["İlk görülme", "Son görülme"]);
    expect(infraFacts(r).map((f) => f.values[0].value)).toEqual(["AS64500", "Example Hosting", "FR"]);
    expect(infraFacts(cs({ as_num: 0 })).some((f) => f.key === "asn")).toBe(false);
    expect(mergedTags(r).map((t) => t.tag)).toEqual(["http scan", "ssh:bruteforce", "vpn"]);
    expect(threatContext(r).crowdsec).toMatchObject({ reputation: "Zararlı", noise: "Yüksek", noiseScore: 10, proxyOrVpn: null });
    expect(contextBadges(r).map((b) => b.label)).toEqual(["CrowdSec: Zararlı", "Arka plan gürültüsü: Yüksek", "VPN"]);
  });
});

describe("report", () => {
  it("shows noise in its own box and an unknown proxy as unknown, not 'no'", () => {
    renderReport(cs(), "analyst");
    const card = screen.getByTestId("crowdsec-context");
    expect(within(card).getByTestId("crowdsec-noise")).toHaveTextContent("Yüksek (10/10)");
    expect(within(card).getByTestId("crowdsec-noise")).toHaveTextContent("tek başına zararlı kararı değildir");
    expect(card).toHaveTextContent("Proxy veya VPNbilinmiyor");
  });

  it("shows the raw fields with their Turkish meaning, lists as words", async () => {
    renderReport(cs(), "analyst");
    await userEvent.click(screen.getByRole("button", { name: /Detayları göster/ }));
    const card = screen.getByTestId("provider-card");
    expect(card).toHaveTextContent("İtibar: Zararlı");
    expect(card).toHaveTextContent("HTTP Scan, ssh:bruteforce");
    expect(card).not.toHaveTextContent('{"name"');
  });

  it("survives fields of the wrong type", () => {
    const broken = cs({ reputation: 5, behaviors: "x", false_positives: null, classifications: [null, 3], scores_overall: "?", background_noise: {} });
    renderReport(broken, "analyst");
    expect(screen.getByTestId("crowdsec-context")).toBeInTheDocument();
  });
});

describe("monthly quota", () => {
  const TEXT = "CrowdSec aylık kotası dolmuş olabilir";

  it("is a note, not a failed row", () => {
    expect(rowCompletion(withQuota())).toMatchObject({ kind: "minor", notes: [TEXT], detail: `${TEXT}.`, monthlyQuotaOnly: true });
    expect(listProgress([withQuota()])).toMatchObject({ done: 1, failed: 0, pending: 0, monthlyQuota: 1 });
    render(<BatchResultsTable results={[withQuota()]} errors={[]} onSelect={() => undefined} />);
    expect(screen.getByText(TEXT)).toHaveAttribute("data-completion", "minor");
    expect(screen.queryByText(/tamamlanamadı/)).not.toBeInTheDocument();
  });

  it("does not hide another provider that waits or failed", () => {
    const vt: ProviderCompletionDTO = { name: "VirusTotal", state: "pending", reason: "minute_limit" };
    const waiting = withQuota({ state: "pending", retryable: true, retry_after_seconds: 20, providers: [vt, QUOTA] });
    expect(rowCompletion(waiting)).toMatchObject({ kind: "primary", state: "pending", monthlyQuotaOnly: false });
    expect(listProgress([waiting])).toMatchObject({ pending: 1, done: 0, monthlyQuota: 1 });
    const failed = withQuota({ ...QUOTA_ONLY, providers: [QUOTA, { name: "Shodan", state: "failed", reason: "provider_error" }] });
    expect(listProgress([failed])).toMatchObject({ failed: 1, done: 0 });
  });

  it("offers no retry and no error wording on a single result", () => {
    render(<CompletionNotice completion={QUOTA_ONLY} onComplete={() => undefined} />);
    const notice = screen.getByTestId("completion-notice");
    expect(notice).toHaveTextContent(TEXT);
    expect(notice).toHaveTextContent("Kota yenilendikten sonra");
    expect(notice).not.toHaveTextContent("tamamlanamadı");
    expect(within(notice).queryByRole("button")).not.toBeInTheDocument();
  });

  it.each(["analyst", "everyday"] as const)("names the quota on the provider card (%s)", (audience) => {
    renderReport(withQuota(), audience);
    const card = screen.getAllByTestId("provider-card")[1];
    expect(card).toHaveTextContent("Aylık kota dolmuş olabilir");
    expect(card).not.toHaveTextContent("429");
    expect(screen.getByTestId("provider-coverage-strip")).not.toHaveTextContent("erişilemedi");
  });

  it("keeps the exported counts a partition of the rows", () => {
    const out = JSON.parse(batchToJson({ results: [withQuota(), cs()], errors: [], summary: {} }));
    expect(out.completion).toEqual({ pending: 0, failed: 0, complete: 1, daily_quota: 0, monthly_quota: 1 });
  });
});

describe("batch query notice", () => {
  const ips = (n: number) => Array.from({ length: n }, (_, i) => `45.33.32.${i + 1}`);
  const keys = (...ids: string[]): ProviderKeyGateState => ({
    kind: "ready", verified: ids.map((id) => ({ provider: id, status: "verified" }) as unknown as ProviderKey),
  });
  async function form(lines: string[], state?: ProviderKeyGateState) {
    render(<BatchForm onSubmit={vi.fn()} submitting={false} keyState={state} />);
    await userEvent.click(screen.getByLabelText(/her satıra bir/i));
    await userEvent.paste(lines.join("\n"));
  }

  it("counts IPs only and follows a forced type", () => {
    const list = ["8.8.8.8", "2001:db8::1", "example.com", "https://1.1.1.1/x"];
    expect(crowdsecQueryCount(list)).toBe(2);
    expect(crowdsecQueryCount(list, "ipv4")).toBe(1);
    expect(crowdsecQueryCount(list, "domain")).toBe(0);
  });

  it("says before starting how many queries more than 20 IPs use", async () => {
    await form([...ips(21), "example.com"], keys("virustotal", "crowdsec"));
    const notice = screen.getByTestId("batch-crowdsec-quota");
    expect(notice).toHaveTextContent("en fazla 21 CrowdSec sorgusu");
    expect(notice).toHaveTextContent("ayda 120");
    expect(screen.getByTestId("batch-submit")).toHaveAccessibleDescription(/21 CrowdSec sorgusu/);
    await userEvent.click(screen.getByRole("checkbox", { name: "Cache kullan" }));
    expect(notice).not.toHaveTextContent("en fazla");
  });

  it("stays quiet for 20 IPs", async () => {
    await form(ips(20), keys("crowdsec"));
    expect(screen.queryByTestId("batch-crowdsec-quota")).not.toBeInTheDocument();
  });

  it("stays quiet without a verified CrowdSec key", async () => {
    await form(ips(30), keys("virustotal"));
    expect(screen.queryByTestId("batch-crowdsec-quota")).not.toBeInTheDocument();
  });
});

describe("API key page", () => {
  function open(status: ProviderKey["status"]) {
    stubFetch({
      encryption_configured: true,
      keys: [{ provider: "crowdsec", name: "CrowdSec", status, last4: null, updated_at: null, checked_at: null, server_key_configured: false }],
    });
    render(
      <MemoryRouter initialEntries={["/settings/api-keys"]}>
        <AuthContext.Provider value={auth("user")}><ApiKeysPage /></AuthContext.Provider>
      </MemoryRouter>,
    );
    return screen.findByTestId("provider-key-crowdsec");
  }

  it("gives the direct links and the monthly quota before a key is added", async () => {
    const card = await open("not_configured");
    const access = within(within(card).getByTestId("key-access"));
    expect(access.getByRole("link", { name: /Hesap aç/ })).toHaveAttribute("href", "https://app.crowdsec.net/sign-up");
    expect(access.getByRole("link", { name: /Key sayfasını aç/ })).toHaveAttribute("href", "https://app.crowdsec.net/settings/cti-api-keys");
    expect(access.getByTestId("key-tip")).toHaveTextContent("+ New Key");
    expect(within(card).getByTestId("key-quota")).toHaveTextContent("Ücretsiz, ayda 120 sorgu");
  });

  it("explains CrowdSec's 429 as the monthly quota and its 403 as an invalid key", async () => {
    let card = await open("rate_limited");
    expect(within(card).getByTestId("key-issue")).toHaveTextContent("CrowdSec aylık kotası dolmuş olabilir");
    expect(within(card).queryByTestId("key-access")).not.toBeInTheDocument();
    document.body.innerHTML = "";
    card = await open("invalid");
    expect(within(card).getByTestId("key-issue")).toHaveTextContent("HTTP 403");
  });
});

describe("saved reports from before CrowdSec", () => {
  const LEGACY = dto(
    [provider("VirusTotal", { malicious_count: 14, total_engines: 94, reputation: -38 }), provider("GreyNoise", GN)],
    { risk: { score: 45, level: "MEDIUM", reasons: [], breakdown: { virustotal: 35, greynoise: 10 }, evidence_status: "complete" } },
  );
  const ID = "11111111-1111-4111-8111-111111111111";
  async function open(role: string, view: string, content: EnrichmentDTO = LEGACY) {
    stubFetch({ report_id: ID, format: "json", created_at: "2026-11-10T10:00:00Z", metadata: {}, content: { ...content, meta: { ...content.meta, audience: view } } });
    render(
      <AuthContext.Provider value={auth(role)}>
        <MemoryRouter initialEntries={[`/reports/${ID}`]}>
          <Routes><Route path="/reports/:reportId" element={<ReportPage />} /></Routes>
        </MemoryRouter>
      </AuthContext.Provider>,
    );
    await screen.findAllByTestId("provider-card");
  }

  it("open for an analyst with the GreyNoise context, points and timeline", async () => {
    await open("analyst", "analyst");
    const context = screen.getByRole("region", { name: "Tehdit bağlamı" });
    expect(within(context).getByText("GreyNoise")).toBeInTheDocument();
    expect(context).toHaveTextContent("Tor exit node");
    expect(screen.queryByTestId("crowdsec-context")).not.toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: "GreyNoise skor katkısı" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Gözlem zaman çizelgesi" })).toHaveTextContent("GreyNoise");
    expect(sourceRows(LEGACY)[1]).toMatchObject({ name: "GreyNoise", verdict: "malicious", points: 10 });
  });

  it("open for a plain user with GreyNoise's plain sentences and name", async () => {
    const summary = { classification: "malicious", noise: true, riot: false, last_seen: "2026-11-09" };
    await open("user", "everyday", { ...LEGACY, providers: [LEGACY.providers[0], provider("GreyNoise", summary)] });
    expect(screen.getAllByTestId("provider-card")[1]).toHaveTextContent("GreyNoise classification: malicious");
    expect(screen.getByTestId("everyday-report")).toHaveTextContent("GreyNoise+10");
  });
});
