/**
 * Client-side IOC type hint (mirrors backend IOCValidator._detect_type order;
 * the server still decides) and the provider ↔ IOC group map, verified
 * against the backend SUPPORTED_IOC_TYPES on 2026-11-10.
 */
import { describe, expect, it } from "vitest";

import { detectIocKind, groupOf, IOC_KIND_LABEL } from "@/lib/iocKind";
import { providersFor } from "@/lib/providerCatalog";

describe("detectIocKind", () => {
  it.each([
    ["8.8.8.8", "ipv4"],
    ["  185.220.101.1 ", "ipv4"],
    ["2001:4860:4860::8888", "ipv6"],
    ["::1", "ipv6"],
    ["44d88612fea8a8f36de82e1278abb02f", "md5"],
    ["3395856ce81f2b7382dee72602f798b642f14140", "sha1"],
    ["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "sha256"],
    ["https://example.com/login", "url"],
    ["HTTP://EXAMPLE.COM", "url"],
    ["user@example.com", "email"],
    ["example.com", "domain"],
    ["sub.evil-site.co.uk", "domain"],
  ])("%s → %s", (value, kind) => {
    expect(detectIocKind(value)).toBe(kind);
  });

  it.each(["", "   ", "999.1.1.1", "hello", "1.2.3", "ftp://x.y", "zz-not-a-hash-zz"])(
    "%j → null",
    (value) => {
      expect(detectIocKind(value)).toBeNull();
    },
  );

  it("has a Turkish-friendly label for every kind", () => {
    expect(IOC_KIND_LABEL.ipv4).toBe("IPv4");
    expect(IOC_KIND_LABEL.email).toBe("E-posta");
    expect(groupOf("sha256")).toBe("hash");
    expect(groupOf("ipv6")).toBe("ip");
  });
});

describe("providersFor", () => {
  const ids = (g: Parameters<typeof providersFor>[0]) => providersFor(g).map((p) => p.id);

  it("matches the backend support table", () => {
    expect(ids("ip")).toEqual(["virustotal", "abuseipdb", "shodan", "otx", "greynoise"]);
    expect(ids("domain")).toEqual(["virustotal", "shodan", "otx"]);
    expect(ids("url")).toEqual(["virustotal", "otx"]);
    expect(ids("hash")).toEqual(["virustotal", "otx"]);
    expect(ids("email")).toEqual(["zerobounce"]);
  });
});
