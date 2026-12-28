/**
 * SOC pivots: defanged copies, links to the providers' own pages, in-app
 * pivot targets and a ticket-ready triage note. Links only ever go to fixed
 * https bases with the indicator URL-encoded.
 */
import { describe, expect, it } from "vitest";

import { defang, externalLinks, pivotTargets, triageNote } from "@/lib/socPivots";
import type { EnrichmentDTO } from "@/types/api";

describe("defang", () => {
  it.each([
    ["185.220.101.47", "ipv4", "185.220.101[.]47"],
    ["evil.example.com", "domain", "evil.example[.]com"],
    ["https://login.example.com/a.b?x=1", "url", "hxxps://login.example[.]com/a.b?x=1"],
    ["http://1.2.3.4/x", "url", "hxxp://1.2.3[.]4/x"],
    ["user@mail.example.com", "email", "user[@]mail.example[.]com"],
    ["44d88612fea8a8f36de82e1278abb02f", "md5", "44d88612fea8a8f36de82e1278abb02f"],
    ["2001:db8::1", "ipv6", "2001[:]db8::1"],
  ])("%s (%s) → %s", (ioc, type, expected) => {
    expect(defang(ioc, type)).toBe(expected);
  });
});

describe("externalLinks", () => {
  it("offers the right provider pages for an IP", () => {
    expect(externalLinks("185.220.101.47", "ipv4")).toEqual([
      { name: "VirusTotal", href: "https://www.virustotal.com/gui/ip-address/185.220.101.47" },
      { name: "AbuseIPDB", href: "https://www.abuseipdb.com/check/185.220.101.47" },
      { name: "Shodan", href: "https://www.shodan.io/host/185.220.101.47" },
      { name: "AlienVault OTX", href: "https://otx.alienvault.com/indicator/ip/185.220.101.47" },
      { name: "CrowdSec", href: "https://app.crowdsec.net/cti/185.220.101.47" },
    ]);
  });

  it("encodes the indicator so it cannot break out of the path", () => {
    const links = externalLinks("https://x.example/a?b=c#d", "url");
    expect(links.map((l) => l.name)).toEqual(["VirusTotal", "AlienVault OTX"]);
    for (const link of links) {
      expect(link.href.startsWith("https://")).toBe(true);
      expect(link.href).not.toContain("#d");
      expect(link.href).toContain(encodeURIComponent("https://x.example/a?b=c#d"));
    }
  });

  it("gives hashes and domains their own pages and never links an email address", () => {
    expect(externalLinks("44d88612fea8a8f36de82e1278abb02f", "md5").map((l) => l.href)).toEqual([
      "https://www.virustotal.com/gui/file/44d88612fea8a8f36de82e1278abb02f",
      "https://otx.alienvault.com/indicator/file/44d88612fea8a8f36de82e1278abb02f",
    ]);
    expect(externalLinks("evil.example.com", "domain").map((l) => l.name)).toEqual(["VirusTotal", "Shodan", "AlienVault OTX"]);
    expect(externalLinks("user@example.com", "email")).toEqual([]);
  });
});

const RESULT: EnrichmentDTO = {
  ioc: "185.220.101.47",
  ioc_type: "ipv4",
  risk: {
    score: 44, level: "MEDIUM", reasons: ["AbuseIPDB: 100% abuse confidence"], detection_confidence: 0.65,
    breakdown: { abuseipdb: 25 }, evidence_status: "partial", provider_coverage: { queried: 2, responded: 1, failed: 1, not_found: 0 },
  },
  providers: [
    { name: "AbuseIPDB", status: "success", data_summary: { abuse_confidence_score: 100, total_reports: 10, domain: "for-privacy.net", hostnames: ["tor-exit-47.for-privacy.net", "185.220.101.47", "bad host!"] } },
    { name: "Shodan", status: "error", data_summary: {}, error: "timeout" },
  ],
  mitre: [{ technique_id: "T1090", technique_name: "Proxy", tactic: "Command and Control" }],
  ai_analysis: null,
  meta: { timestamp: "2026-11-10T14:02:11Z", request_id: "req_7f3a" },
};

describe("pivotTargets", () => {
  it("lists analysable related indicators, never the IOC itself or junk", () => {
    expect(pivotTargets(RESULT)).toEqual([
      { value: "tor-exit-47.for-privacy.net", kind: "domain", source: "Hostname" },
      { value: "for-privacy.net", kind: "domain", source: "Domain" },
    ]);
  });
});

describe("triageNote", () => {
  it("summarises the verdict in Markdown with a defanged indicator", () => {
    const note = triageNote(RESULT);
    expect(note).toContain("## IOC triajı: 185.220.101[.]47 (ipv4)");
    expect(note).toContain("- Risk: 44/100 (MEDIUM) · detection confidence %65");
    expect(note).toContain("- AbuseIPDB: Kötü niyetli — %100 güven · 10 rapor");
    expect(note).toContain("- Shodan: Yanıt yok");
    expect(note).toContain("T1090 Proxy");
    expect(note).toContain("request_id: req_7f3a");
    expect(note).not.toContain("185.220.101.47");
  });

  it("flattens newlines and markdown control characters from provider text", () => {
    const hostile: EnrichmentDTO = {
      ...RESULT,
      providers: [{ name: "GreyNoise", status: "success", data_summary: { classification: "malicious", name: "x\n## injected [link](http://e)" } }],
    };
    const note = triageNote(hostile);
    expect(note).not.toContain("\n## injected");
    expect(note).not.toContain("[link](");
  });
});
