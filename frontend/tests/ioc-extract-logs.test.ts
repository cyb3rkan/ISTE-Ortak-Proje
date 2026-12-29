/**
 * Indicators from real log formats. A key=value prefix or a port must not hide
 * the indicator, a URL stays in one piece, and an address of the internal
 * network is left out (the server refuses it) but counted.
 */
import { describe, expect, it } from "vitest";

import { extractFromText, extractIocs, refang } from "@/lib/iocExtract";
import { isInternalTarget } from "@/lib/internalAddress";

describe("log samples", () => {
  it("FortiGate: key=value pairs, app and attack names are not domains", () => {
    const log =
      'date=2026-12-28 time=10:15:02 devname="FGT.HQ" logver=700140 type="utm" srcip=192.168.10.25 srcport=51544 ' +
      'dstip=185.220.101.47 dstport=443 hostname="evil-login.example.com" app="HTTP.BROWSER" ' +
      'attack="Apache.Log4j.Error.Log.Remote.Code.Execution" url=https://a.example.com/x?id=1&b=2 msg="file setup.exe"';
    expect(extractFromText(log)).toMatchObject({
      iocs: ["185.220.101.47", "evil-login.example.com", "https://a.example.com/x?id=1&b=2"],
      skippedInternal: 1,
    });
  });

  it("OPNsense/pf: filterlog CSV and the tcpdump address.port form", () => {
    const log = [
      "<134>1 2026-12-28T10:15:02+03:00 fw filterlog 4242 - [meta sequenceId=\"7\"] 5,,,02f4bab031b57d1e30553ce08e0ec131,igb0,match,block,in,4,0x0,,52,1301,0,DF,6,tcp,60,185.220.101.47,10.0.0.5,51544,22,0,S,1:2,,64240,,mss",
      "rule 5/0(match): block in on em0: 45.155.205.233.51544 > 10.0.0.5.22: Flags [S], seq 1",
    ].join("\n");
    const { iocs, skippedInternal } = extractFromText(log);
    expect(iocs).toContain("185.220.101.47");
    expect(iocs).toContain("45.155.205.233");
    expect(iocs.some((i) => i.startsWith("10."))).toBe(false);
    expect(skippedInternal).toBe(1);
  });

  it("OPNsense: the firewall's own host name is internal, not an indicator", () => {
    const line = "<134>1 2026-12-28T10:15:02+03:00 OPNsense.localdomain filterlog 4242 - [meta sequenceId=\"7\"] 5,,,1000,igb0,match,block,in,4,0x0,,52,1301,0,DF,6,tcp,60,185.220.101.47,203.0.113.10,51544,22,0,S,1,,64240,,mss";
    expect(extractFromText(line)).toMatchObject({ iocs: ["185.220.101.47", "203.0.113.10"], skippedInternal: 1 });
  });

  it("Cisco ASA: interface:address/port and address:URL", () => {
    const log = [
      "%ASA-6-302013: Built inbound TCP connection 9 for outside:185.220.101.47/51544 (185.220.101.47/51544) to inside:10.1.1.5/22 (45.155.205.10/22)",
      "%ASA-5-304001: 10.1.1.9 Accessed URL 45.155.205.233:http://bad.example.net/a?x=1",
      "%ASA-2-106001: Inbound TCP connection denied from 91.92.240.7/4455 to 45.155.205.10/22 flags SYN",
      "%ASA-6-302013: Built inbound TCP connection 10 for outside:2001:4860:4860::8888/53 to inside:10.1.1.5/53",
    ].join("\n");
    expect(extractFromText(log)).toMatchObject({
      iocs: ["185.220.101.47", "45.155.205.10", "45.155.205.233", "http://bad.example.net/a?x=1", "91.92.240.7", "2001:4860:4860::8888"],
      skippedInternal: 2,
    });
  });

  it("Windows event log: tabbed text and its JSON-escaped form", () => {
    const text = [
      "Provider Name: Microsoft-Windows-Security-Auditing  Event ID: 4625",
      "Account Name:\t\tAdministrator",
      "Process Name:\t\tC:\\Windows\\System32\\winlogon.exe",
      "Workstation Name:\tPC-7.corp.local",
      "Source Network Address:\t185.220.101.47",
      "Source Port:\t\t51544",
      "Hashes: MD5=44D88612FEA8A8F36DE82E1278ABB02F,IMPHASH=00000000000000000000000000000001",
    ].join("\r\n");
    const { iocs, skippedInternal } = extractFromText(text);
    expect(iocs.slice(0, 2)).toEqual(["185.220.101.47", "44D88612FEA8A8F36DE82E1278ABB02F"]);
    expect(iocs.join(" ")).not.toMatch(/winlogon|corp\.local|Microsoft/);
    expect(skippedInternal).toBe(1);
    expect(extractIocs(String.raw`{"message":"Source Network Address:\t185.220.101.47\r\n\tSource Port:\t51544"}`))
      .toEqual(["185.220.101.47"]);
  });

  it("plain e-mail text", () => {
    const mail = [
      "Received: from mail.bad.example.net (unknown [185.220.101.47])",
      "From: Muhasebe <fatura@bad.example.net>",
      "Ekteki report.pdf dosyasını açın: hxxps[://]bad[.]example[.]net/giris?id=1, sonra setup.exe çalıştırın.",
    ].join("\n");
    expect(extractIocs(mail)).toEqual([
      "mail.bad.example.net", "185.220.101.47", "fatura@bad.example.net", "https://bad.example.net/giris?id=1",
    ]);
  });

  it("JSON log: field names are not domains, escaped slashes are undone", () => {
    const log = String.raw`{"source.ip":"185.220.101.47","event.id": 7,"host.name":"evil.example.com:8443","url":"https:\/\/a.example.com\/x?id=1&b=2","destination":{"ip":"172.16.4.4"}}`;
    expect(extractFromText(log)).toMatchObject({
      iocs: ["185.220.101.47", "evil.example.com", "https://a.example.com/x?id=1&b=2"],
      skippedInternal: 1,
    });
  });
});

describe("prefixes and ports", () => {
  it.each([
    ["src=185.220.101.47", ["185.220.101.47"]],
    ["dhost=evil.example.com:443", ["evil.example.com"]],
    ["185.220.101.47:8080", ["185.220.101.47"]],
    ["[2001:4860:4860::8888]:443", ["2001:4860:4860::8888"]],
    ["src=[2001:4860:4860::8888]:443", ["2001:4860:4860::8888"]],
    ["http://185.220.101.47:8080/a", ["http://185.220.101.47:8080/a"]],
    ["url=http://[2001:4860:4860::8888]:8080/a", ["http://[2001:4860:4860::8888]:8080/a"]],
    ["https://a.com/x?id=1&b=2", ["https://a.com/x?id=1&b=2"]],
    ["https://a.com/r?u=https://b.com/x", ["https://a.com/r?u=https://b.com/x"]],
    ["185.220.101.47:51544->45.155.205.233:22", ["185.220.101.47", "45.155.205.233"]],
    ["185.220.101.0/24 version=1.2.3.4 Chrome/120.0.0.0", []],
    ["report.pdf file=setup.exe nginx.conf", []],
  ])("%s", (text, expected) => {
    expect(extractIocs(text)).toEqual(expected);
  });

  it.each([
    ["hxxps[://]evil[.]com/a", "https://evil.com/a"],
    ["hxxp[:]//evil[.]com", "http://evil.com"],
  ])("refangs %s", (input, output) => {
    expect(refang(input)).toBe(output);
    expect(extractIocs(input)).toEqual([output]);
  });
});

describe("internal addresses (the backend's list and common local suffixes)", () => {
  it.each([
    "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.255",
    "192.0.0.1", "192.168.1.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fd00::1", "fe80::1",
    "ff02::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::",
    "http://127.1/a", "http://192.168.1.1:8080/x", "http://[::1]/", "https://nas.local/", "pc.corp.local", "a@corp.internal",
    "OPNsense.localdomain", "nas.lan", "router.home", "dc1.corp", "wiki.intranet", "db.private", "http://nas.lan:8080/x", "a@mail.corp",
  ])("skips %s", (value) => {
    expect(isInternalTarget(value)).toBe(true);
    expect(extractFromText(value)).toMatchObject({ iocs: [], skippedInternal: 1 });
  });

  it.each([
    "8.8.8.8", "100.128.0.1", "172.32.0.1", "192.0.2.1", "203.0.113.9", "2001:db8::1", "::ffff:8.8.8.8",
    "https://example.com/?next=127.0.0.1", "local.example.com", "a@example.com",
    "evil-lan.com", "lan.example.com", "evilcorp.com", "home.example.net", "badlan.net", "private.example.org",
  ])("keeps %s", (value) => {
    expect(isInternalTarget(value)).toBe(false);
    expect(extractIocs(value)).toEqual([value]);
  });

  it("counts an address once however often it is repeated", () => {
    expect(extractFromText("10.0.0.1 10.0.0.1:80 10.0.0.2").skippedInternal).toBe(2);
  });
});

describe("very long text", () => {
  it("scans a whole 1 MB log, including its end, quickly", () => {
    const line = "date=2026-12-28 srcip=10.0.0.5 dstip=8.8.8.8 action=deny service=HTTPS\n";
    const text = `${line.repeat(Math.floor((1024 * 1024) / line.length))}dstip=185.220.101.47`;
    const start = performance.now();
    const found = extractFromText(text);
    expect(performance.now() - start).toBeLessThan(3000);
    expect(found).toEqual({ iocs: ["8.8.8.8", "185.220.101.47"], skippedInternal: 1, truncated: false });
  });

  it.each([
    ["dots", `${".".repeat(1_000_000)}x`],
    ["one word", "a".repeat(1_000_000)],
    ["brackets", "[".repeat(1_000_000)],
    ["colons", "a:".repeat(500_000)],
    ["equals", "a=".repeat(500_000)],
    ["quotes", '"a'.repeat(500_000)],
    ["schemes", "http://".repeat(140_000)],
  ])("does not hang on 1 MB of %s", (_name, text) => {
    const start = performance.now();
    extractFromText(text);
    expect(performance.now() - start).toBeLessThan(3000);
  });

  it("says when the text was too long to scan completely", () => {
    const found = extractFromText(`8.8.8.8 ${"x ".repeat(1_100_000)}1.1.1.1`);
    expect(found.iocs).toEqual(["8.8.8.8"]);
    expect(found.truncated).toBe(true);
  });
});
