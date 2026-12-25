/**
 * SOC tools in the analyst report: threat-hunting query templates (Splunk,
 * Microsoft Sentinel KQL, Elastic KQL) and a STIX 2.1 bundle download, built
 * in the browser. IOC values are escaped for each language; nothing is sent.
 */
import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

const download = vi.hoisted(() => ({ downloadTextFile: vi.fn() }));
vi.mock("@/lib/download", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/download")>()),
  downloadTextFile: download.downloadTextFile,
}));

import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { AnalystReport } from "@/components/report/AnalystReport";
import { EverydayReport } from "@/components/report/EverydayReport";
import { huntQueries } from "@/lib/huntQueries";
import { stixPattern, toStixBundle } from "@/lib/stix";
import type { EnrichmentDTO } from "@/types/api";

function dto(ioc: string, iocType: string, level = "HIGH", mitre: EnrichmentDTO["mitre"] = []): EnrichmentDTO {
  return {
    ioc, ioc_type: iocType,
    risk: { score: 82, level, reasons: ["VirusTotal: 40/90 engines flagged as malicious."], detection_confidence: 0.8 },
    providers: [], mitre, meta: { timestamp: "2026-11-10T08:00:00+00:00" },
  } as unknown as EnrichmentDTO;
}

describe("STIX 2.1", () => {
  it.each([
    ["8.8.8.8", "ipv4", "[ipv4-addr:value = '8.8.8.8']"],
    ["2001:db8::1", "ipv6", "[ipv6-addr:value = '2001:db8::1']"],
    ["evil.example", "domain", "[domain-name:value = 'evil.example']"],
    ["https://x.example/a", "url", "[url:value = 'https://x.example/a']"],
    ["user@x.example", "email", "[email-addr:value = 'user@x.example']"],
    ["44d88612fea8a8f36de82e1278abb02f", "md5", "[file:hashes.MD5 = '44d88612fea8a8f36de82e1278abb02f']"],
    ["3395856ce81f2b7382dee72602f798b642f14140", "sha1", "[file:hashes.'SHA-1' = '3395856ce81f2b7382dee72602f798b642f14140']"],
    ["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "sha256", "[file:hashes.'SHA-256' = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f']"],
  ])("pattern for %s (%s)", (ioc, type, pattern) => {
    expect(stixPattern(ioc, type)).toBe(pattern);
  });

  it("escapes quotes and backslashes inside the pattern string", () => {
    expect(stixPattern("https://x.example/a'b\\c", "url")).toBe("[url:value = 'https://x.example/a\\'b\\\\c']");
  });

  it("builds a bundle with an indicator, its ATT&CK techniques and 'indicates' links", () => {
    const bundle = toStixBundle(
      [dto("8.8.8.8", "ipv4", "CRITICAL", [{ technique_id: "T1090", technique_name: "Proxy", tactic: "Command and Control" }]), dto("odd", "unknown")],
      new Date("2026-11-10T09:00:00Z"),
    );
    expect(bundle.type).toBe("bundle");
    expect(bundle.id).toMatch(/^bundle--[0-9a-f-]{36}$/);
    const indicator = bundle.objects.find((o) => o.type === "indicator")!;
    expect(indicator).toMatchObject({
      spec_version: "2.1", pattern_type: "stix", pattern: "[ipv4-addr:value = '8.8.8.8']",
      valid_from: "2026-11-10T08:00:00.000Z", indicator_types: ["malicious-activity"], confidence: 80,
      created: "2026-11-10T09:00:00.000Z",
    });
    const attack = bundle.objects.find((o) => o.type === "attack-pattern")!;
    expect(attack).toMatchObject({ name: "Proxy", external_references: [{ source_name: "mitre-attack", external_id: "T1090" }] });
    expect(bundle.objects.find((o) => o.type === "relationship")).toMatchObject({
      relationship_type: "indicates", source_ref: indicator.id, target_ref: attack.id,
    });
    expect(bundle.objects.filter((o) => o.type === "indicator")).toHaveLength(1); // unknown type skipped
  });
});

describe("threat-hunting queries", () => {
  it("escapes the IOC for each query language", () => {
    const q = huntQueries('https://x.example/a"b', "url");
    expect(q.splunk).toContain('url="https://x.example/a\\"b"');
    expect(q.kql).toContain('RemoteUrl == "https://x.example/a\\"b"');
    expect(q.elastic).toContain('url.full : "https://x.example/a\\"b"');
  });

  it("uses the hash field that matches the hash type", () => {
    expect(huntQueries("44d88612fea8a8f36de82e1278abb02f", "md5").kql).toContain("MD5 ==");
    expect(huntQueries("44d88612fea8a8f36de82e1278abb02f", "md5").elastic).toContain("file.hash.md5");
  });

  it("shows the queries with a language switch and a copy button in the SOC report", async () => {
    render(<MemoryRouter><AnalystReport result={dto("8.8.8.8", "ipv4")} /></MemoryRouter>);
    const tools = screen.getByRole("region", { name: "Tehdit avı ve paylaşım" });
    expect(within(tools).getByTestId("hunt-query")).toHaveTextContent('src_ip="8.8.8.8"');
    await userEvent.click(within(tools).getByRole("tab", { name: "Microsoft Sentinel (KQL)" }));
    expect(within(tools).getByTestId("hunt-query")).toHaveTextContent('RemoteIP == "8.8.8.8"');
    expect(within(tools).getByRole("tab", { name: "Microsoft Sentinel (KQL)" })).toHaveAttribute("aria-selected", "true");
    expect(within(tools).getByRole("button", { name: /Sorguyu kopyala/ })).toBeInTheDocument();
  });

  it("downloads the STIX bundle for this IOC", async () => {
    download.downloadTextFile.mockReset();
    render(<MemoryRouter><AnalystReport result={dto("evil.example", "domain")} /></MemoryRouter>);
    await userEvent.click(screen.getByRole("button", { name: "STIX 2.1 indir" }));
    const [name, content, mime] = download.downloadTextFile.mock.calls[0];
    expect(name).toMatch(/^stix-evil\.example\.json$/);
    expect(mime).toBe("application/json");
    expect(JSON.parse(content).objects[0].pattern).toBe("[domain-name:value = 'evil.example']");
  });

  it("is not part of the everyday report", () => {
    render(<MemoryRouter><EverydayReport result={dto("8.8.8.8", "ipv4")} /></MemoryRouter>);
    expect(screen.queryByRole("region", { name: "Tehdit avı ve paylaşım" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /STIX/ })).not.toBeInTheDocument();
  });
});

describe("batch STIX export", () => {
  it("offers all results as one bundle in the analyst view", async () => {
    download.downloadTextFile.mockReset();
    render(<MemoryRouter><BatchResultsTable results={[dto("8.8.8.8", "ipv4"), dto("evil.example", "domain")]} errors={[]} allowJson /></MemoryRouter>);
    await userEvent.click(screen.getByRole("button", { name: "STIX indir" }));
    const [name, content] = download.downloadTextFile.mock.calls[0];
    expect(name).toMatch(/^toplu-analiz-\d{8}-\d{4}-stix\.json$/);
    expect(JSON.parse(content).objects.filter((o: { type: string }) => o.type === "indicator")).toHaveLength(2);
  });
});
