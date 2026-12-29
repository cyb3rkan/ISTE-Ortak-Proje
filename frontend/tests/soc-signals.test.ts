/**
 * SOC report signals: pure derivations from an EnrichmentDTO. Every value
 * comes from fields the server already sent; nothing is invented when a field
 * is absent, and a provider's own verdict never changes the risk score.
 */
import { describe, expect, it } from "vitest";

import {
  abuseCategoryName,
  abuseDetails,
  consensus,
  contextBadges,
  cveIds,
  infraFacts,
  mergedTags,
  openPorts,
  sightings,
  sourceRows,
  threatContext,
  timelineEvents,
} from "@/lib/socSignals";
import type { EnrichmentDTO, ProviderResultDTO } from "@/types/api";

const provider = (name: string, data_summary: Record<string, unknown>, extra: Partial<ProviderResultDTO> = {}): ProviderResultDTO => ({
  name, status: "success", data_summary, response_time_ms: 100, ...extra,
});

function dto(providers: ProviderResultDTO[], over: Partial<EnrichmentDTO> = {}): EnrichmentDTO {
  return {
    ioc: "185.220.101.47",
    ioc_type: "ipv4",
    risk: { score: 44, level: "MEDIUM", reasons: [], breakdown: { virustotal: 4, abuseipdb: 25, otx: 15 } },
    providers,
    mitre: [],
    ai_analysis: null,
    meta: { timestamp: "2026-11-10T14:02:11Z", from_cache: false, execution_time_ms: 2140 },
    ...over,
  };
}

const VT = provider("VirusTotal", { malicious_count: 14, suspicious_count: 3, harmless_count: 52, undetected_count: 25, total_engines: 94, reputation: -38, asn: 60729, as_owner: "Stiftung Erneuerbare Freiheit", country: "DE", tags: ["tor", "proxy"], last_analysis_date: 1794304800 }, { response_time_ms: 612 });
const ABUSE = provider("AbuseIPDB", { abuse_confidence_score: 100, total_reports: 2873, num_distinct_users: 412, country_code: "DE", usage_type: "Reserved", isp: "Stiftung Erneuerbare Freiheit", domain: "for-privacy.net", is_whitelisted: false, is_tor: true, last_reported_at: "2026-11-10T12:51:03+00:00", categories: [14, 18, 22, 99] });
const SHODAN = provider("Shodan", { ports: [22, 443, 9001], hostnames: ["tor-exit-47.for-privacy.net"], country_code: "NL", org: "Stiftung Erneuerbare Freiheit", asn: "AS60729", os: "Linux", tags: ["self-signed"], vulns: ["CVE-2024-6387", "not-a-cve", "CVE-2023-38408"], vulns_count: 2, last_update: "2026-11-08T03:12:44" });
const OTX = provider("AlienVault OTX", { pulse_count: 37, tags: ["Tor", "scanner"], malware_families: ["Cobalt Strike", { display_name: "Mirai" }], industries: ["Finance"], pulse_references: [{ name: "Tor exit nodes", author: "AlienVault" }] });
const GN = provider("GreyNoise", { classification: "malicious", noise: true, riot: false, name: "Tor exit node", tags: ["Tor", "SSH Bruteforcer"], first_seen: "2025-03-02", last_seen: "2026-11-09", vpn: false });
const FULL = dto([VT, ABUSE, SHODAN, OTX, GN]);

describe("sourceRows", () => {
  it("reads each provider's own verdict, key indicator, freshness, latency and score points", () => {
    const rows = sourceRows(FULL);
    const by = Object.fromEntries(rows.map((r) => [r.name, r]));
    expect(by.VirusTotal).toMatchObject({ verdict: "malicious", responseMs: 612, points: 4, lastSeen: 1794304800 * 1000 });
    expect(by.VirusTotal.indicator).toBe("14/94 motor malicious · 3 suspicious · itibar −38");
    expect(by.AbuseIPDB).toMatchObject({ verdict: "malicious", points: 25 });
    expect(by.AbuseIPDB.indicator).toBe("%100 güven · 2.873 rapor · 412 raporlayan");
    expect(by.GreyNoise.verdict).toBe("malicious");
    expect(by["AlienVault OTX"].verdict).toBe("suspicious");
    expect(by.Shodan.verdict).toBe("context");
    expect(by.Shodan.points).toBeNull();
  });

  it("grades VirusTotal and AbuseIPDB by thresholds and never calls a failed provider clean", () => {
    const rows = sourceRows(dto([
      provider("VirusTotal", { malicious_count: 1, suspicious_count: 0, total_engines: 90 }),
      provider("AbuseIPDB", { abuse_confidence_score: 0, total_reports: 0 }),
      provider("GreyNoise", {}, { status: "timeout", error: "timeout" }),
      provider("AlienVault OTX", {}, { status: "not_found" }),
    ]));
    expect(rows.map((r) => r.verdict)).toEqual(["suspicious", "clean", "failed", "no_data"]);
    expect(rows[2].indicator).toBeTruthy();
  });

  it("calls an indicator OTX has no pulse for unrecorded, not clean", () => {
    const rows = sourceRows(dto([provider("AlienVault OTX", { pulse_count: 0 })]));
    expect(rows[0]).toMatchObject({ verdict: "no_data", indicator: "0 pulse" });
    expect(consensus(rows)).toMatchObject({ clean: 0, answered: 1 });
  });

  it("treats a whitelisted IP and a GreyNoise RIOT service as clean", () => {
    const rows = sourceRows(dto([
      provider("AbuseIPDB", { abuse_confidence_score: 90, is_whitelisted: true }),
      provider("GreyNoise", { classification: "benign", riot: true, name: "Google" }),
    ]));
    expect(rows.map((r) => r.verdict)).toEqual(["clean", "clean"]);
  });
});

describe("consensus", () => {
  it("counts verdicts among providers that answered", () => {
    expect(consensus(sourceRows(FULL))).toEqual({ malicious: 3, suspicious: 1, clean: 0, answered: 5 });
    const partial = sourceRows(dto([VT, provider("Shodan", {}, { status: "error" })]));
    expect(consensus(partial)).toEqual({ malicious: 1, suspicious: 0, clean: 0, answered: 1 });
  });
});

describe("timelineEvents", () => {
  it("puts every provider date and the analysis on one ascending axis, skipping bad dates", () => {
    const events = timelineEvents(dto([VT, ABUSE, SHODAN, provider("GreyNoise", { first_seen: "2025-03-02", last_seen: "garbage" })]));
    expect(events.map((e) => e.label)).toEqual([
      "İlk görülme", "Shodan taraması", "VirusTotal analizi", "Son abuse raporu", "Bu analiz",
    ]);
    expect(events.map((e) => e.source)).toEqual(["GreyNoise", "Shodan", "VirusTotal", "AbuseIPDB", "IOC Enricher"]);
    const times = events.map((e) => e.at);
    expect([...times].sort((a, b) => a - b)).toEqual(times);
  });
});

describe("infraFacts", () => {
  it("merges the same fact across providers and flags agreement or disagreement", () => {
    const facts = Object.fromEntries(infraFacts(FULL).map((f) => [f.key, f]));
    expect(facts.asn.values).toEqual([{ value: "AS60729", sources: ["VirusTotal", "Shodan"] }]);
    expect(facts.asn.status).toBe("agree");
    expect(facts.country.status).toBe("differ");
    expect(facts.country.values.map((v) => v.value)).toEqual(["DE", "NL"]);
    expect(facts.country.values[0].sources).toEqual(["VirusTotal", "AbuseIPDB"]);
    expect(facts.hostnames.values.map((v) => v.value)).toEqual(["tor-exit-47.for-privacy.net"]);
    expect(facts.hostnames.status).toBe("list");
    expect(facts.usage_type.values).toEqual([{ value: "Reserved", sources: ["AbuseIPDB"] }]);
    expect(facts.usage_type.status).toBe("single");
  });

  it("returns nothing for providers that sent no infrastructure", () => {
    expect(infraFacts(dto([provider("AlienVault OTX", { pulse_count: 2 })]))).toEqual([]);
  });
});

describe("ports and CVEs", () => {
  it("prefers Shodan services and annotates notable ports", () => {
    const withServices = dto([provider("Shodan", { ports: [22, 9001], services: [{ port: 22, transport: "tcp", product: "OpenSSH", version: "8.9" }, { port: 9001, transport: "tcp", product: "", version: "" }] })]);
    expect(openPorts(withServices)).toEqual([
      { port: 22, transport: "tcp", service: "OpenSSH 8.9", known: "SSH", note: null },
      { port: 9001, transport: "tcp", service: null, known: "Tor ORPort", note: "Tor relay portu" },
    ]);
    expect(openPorts(FULL).map((p) => [p.port, p.transport])).toEqual([[22, null], [443, null], [9001, null]]);
  });

  it("keeps only well-formed CVE ids", () => {
    expect(cveIds(FULL)).toEqual(["CVE-2023-38408", "CVE-2024-6387"]);
  });
});

describe("AbuseIPDB details", () => {
  it("names the report categories and drops unknown ids", () => {
    expect(abuseCategoryName(18)).toBe("Brute-Force");
    expect(abuseCategoryName(99)).toBeNull();
    const details = abuseDetails(FULL)!;
    expect(details.categories).toEqual([
      { id: 14, name: "Port Scan" }, { id: 18, name: "Brute-Force" }, { id: 22, name: "SSH" },
    ]);
    expect(details.recent).toEqual([]);
  });

  it("lists recent reports without any free-text comment", () => {
    const details = abuseDetails(dto([provider("AbuseIPDB", { abuse_confidence_score: 50, recent_reports: [
      { reported_at: "2026-11-10T12:51:03+00:00", categories: [18, 22], reporter_country: "NL", comment: "leak me" },
      { reported_at: "bad", categories: "x" },
    ] })]))!;
    expect(details.recent).toEqual([
      { at: Date.parse("2026-11-10T12:51:03+00:00"), categories: ["Brute-Force", "SSH"], country: "NL" },
    ]);
    expect(JSON.stringify(details)).not.toContain("leak me");
  });
});

describe("threat context, tags and badges", () => {
  it("reads GreyNoise and OTX context, normalising malware family shapes", () => {
    const ctx = threatContext(FULL);
    expect(ctx.greynoise).toMatchObject({ classification: "malicious", actor: "Tor exit node", noise: true, riot: false, vpn: false });
    expect(ctx.otx).toMatchObject({ pulses: 37, malwareFamilies: ["Cobalt Strike", "Mirai"], industries: ["Finance"] });
    expect(ctx.otx!.pulseRefs).toEqual([{ name: "Tor exit nodes", author: "AlienVault" }]);
  });

  it("merges tags case-insensitively with their sources, most-reported first", () => {
    const tags = mergedTags(FULL);
    expect(tags[0]).toEqual({ tag: "tor", sources: ["VirusTotal", "AlienVault OTX", "GreyNoise"] });
    expect(tags.map((t) => t.tag)).toContain("ssh bruteforcer");
  });

  it("derives context badges only from fields that are present", () => {
    const labels = contextBadges(FULL).map((b) => b.label);
    expect(labels).toEqual(expect.arrayContaining([
      "Tor çıkış düğümü", "GreyNoise: malicious", "Internet scanner", "AbuseIPDB whitelist'inde değil", "Kullanım: Reserved", "2 CVE",
    ]));
    expect(contextBadges(dto([provider("AlienVault OTX", { pulse_count: 1 })]))).toEqual([]);
  });
});

describe("timezone-less timestamps", () => {
  it("reads a server timestamp without an offset as UTC (the backend sends naive utcnow)", async () => {
    const { formatTimestamp } = await import("@/components/report/reportLanguage");
    const { toEpochMs } = await import("@/lib/socSignals");
    expect(toEpochMs("2026-11-10T14:02:11.120000")).toBe(Date.parse("2026-11-10T14:02:11.120Z"));
    expect(toEpochMs("2026-11-08T03:12:44")).toBe(Date.parse("2026-11-08T03:12:44Z"));
    expect(toEpochMs("2026-11-10T12:51:03+00:00")).toBe(Date.parse("2026-11-10T12:51:03Z"));
    expect(toEpochMs("2025-03-02")).toBe(Date.parse("2025-03-02T00:00:00Z"));
    expect(formatTimestamp("2026-11-10T14:02:11")).toBe(formatTimestamp("2026-11-10T14:02:11Z"));
  });
});

describe("timezone-less timestamps elsewhere", () => {
  it("logs a cached result's write time and STIX times as UTC", async () => {
    const { logAnalyses } = await import("@/lib/analysisLog");
    const { toStixBundle } = await import("@/lib/stix");
    sessionStorage.clear();
    const naive = dto([], { meta: { timestamp: "2026-11-10T14:02:11", from_cache: true } });
    const log = logAnalyses("tz-user", [naive]);
    expect(log.entries[0].writtenAt).toBe(Date.parse("2026-11-10T14:02:11Z"));
    const bundle = JSON.stringify(toStixBundle([naive], new Date("2026-11-10T15:00:00Z")));
    expect(bundle).toContain("2026-11-10T14:02:11.000Z");
  });
});

describe("sightings", () => {
  it("does not take an analysis, scan or report date for a first sighting", () => {
    const seen = sightings(dto([VT, ABUSE, SHODAN]));
    expect(seen.first).toBeNull();
    expect(seen.last?.source).toBe("AbuseIPDB");
  });

  it("uses the earliest first-seen date a source reports, even when a scan is older", () => {
    const seen = sightings(dto([
      provider("Shodan", { last_update: "2020-01-01" }),
      provider("CrowdSec", { first_seen: "2025-06-01", last_seen: "2026-11-01" }),
      provider("GreyNoise", { first_seen: "2025-03-02" }),
    ]));
    expect(seen.first).toMatchObject({ source: "GreyNoise", kind: "first" });
    expect(sightings(dto([provider("CrowdSec", { last_seen: "2026-11-01" })])).first).toBeNull();
  });
});

describe("Tor exit node badge", () => {
  const TOR = "Tor çıkış düğümü";
  const labels = (r: EnrichmentDTO) => contextBadges(r).map((b) => b.label);

  it.each([
    ["AbuseIPDB is_tor", provider("AbuseIPDB", { is_tor: true })],
    ["CrowdSec proxy:tor", provider("CrowdSec", { classifications: [{ name: "proxy:tor", label: "Tor" }] })],
    ["an older GreyNoise report", provider("GreyNoise", { tor: true })],
  ])("is shown for an IP with %s", (_name, p) => {
    expect(labels(dto([p]))).toContain(TOR);
    expect(labels(dto([p], { ioc: "2001:db8::1", ioc_type: "ipv6" }))).toContain(TOR);
    expect(labels(dto([p], { ioc: "evil.example.com", ioc_type: "domain" }))).not.toContain(TOR);
  });

  it("is not shown for a VirusTotal or OTX tag alone; the tag stays in the list", () => {
    const tagged = dto([VT, OTX, provider("AbuseIPDB", { is_tor: false })]);
    expect(labels(tagged)).not.toContain(TOR);
    expect(mergedTags(tagged)[0]).toEqual({ tag: "tor", sources: ["VirusTotal", "AlienVault OTX"] });
  });
});
