/**
 * Pulling indicators out of free text (threat reports, logs, e-mails) and
 * undoing "defanged" notation, as SOC teams receive them.
 */
import { describe, expect, it } from "vitest";

import { parseBatchInput } from "@/lib/batch";
import { analyzeBatchLines, extractIocs, refang } from "@/lib/iocExtract";

describe("refang", () => {
  it.each([
    ["hxxp://evil[.]com/x", "http://evil.com/x"],
    ["HXXPS://a(.)b{.}c", "https://a.b.c"],
    ["evil[dot]com", "evil.com"],
    ["user[@]example[.]com", "user@example.com"],
    ["user[at]example.com", "user@example.com"],
    ["http[:]//x.y", "http://x.y"],
    ["185.220.101[.]1", "185.220.101.1"],
    ["8.8.8.8", "8.8.8.8"],
  ])("%s → %s", (input, output) => {
    expect(refang(input)).toBe(output);
  });
});

describe("extractIocs", () => {
  const report = [
    "Şüpheli bağlantılar tespit edildi:",
    "  kaynak 185.220.101.1 -> hxxp://evil-login[.]com/verify,",
    "  alıcı: finance@example.com",
    "  ek dosya hash: 44d88612fea8a8f36de82e1278abb02f (payload.exe)",
    "185.220.101.1",
    "malware-c2.example[.]net; 2001:4860:4860::8888",
    "bu satır bir IOC değil",
  ].join("\n");

  it("finds every indicator once, in order, refanged", () => {
    expect(extractIocs(report)).toEqual([
      "185.220.101.1",
      "http://evil-login.com/verify",
      "finance@example.com",
      "44d88612fea8a8f36de82e1278abb02f",
      "malware-c2.example.net",
      "2001:4860:4860::8888",
    ]);
  });

  it("does not take file names for domains or the domain inside a URL/e-mail", () => {
    const found = extractIocs("open invoice.pdf and run setup.exe from https://cdn.example.org/a.js");
    expect(found).toEqual(["https://cdn.example.org/a.js"]);
  });

  it("strips wrapping punctuation and quotes", () => {
    expect(extractIocs(`"8.8.8.8", <evil.example.com>. (1.1.1.1)`)).toEqual([
      "8.8.8.8",
      "evil.example.com",
      "1.1.1.1",
    ]);
  });

  it("returns nothing for text without indicators", () => {
    expect(extractIocs("merhaba dünya\nnasılsın?")).toEqual([]);
  });
});

describe("analyzeBatchLines", () => {
  it("marks kind, refang, duplicate and unrecognised lines", () => {
    const lines = analyzeBatchLines("185.220.101.1\nhxxp://evil[.]com\n\n185.220.101.1\nhello\n");
    expect(lines).toEqual([
      { value: "185.220.101.1", kind: "ipv4", refanged: false, duplicate: false },
      { value: "http://evil.com", kind: "url", refanged: true, duplicate: false },
      { value: "185.220.101.1", kind: "ipv4", refanged: false, duplicate: true },
      { value: "hello", kind: null, refanged: false, duplicate: false },
    ]);
  });

  it("feeds parseBatchInput: submitted values are refanged and de-duplicated", () => {
    const parsed = parseBatchInput("evil[.]com\nevil.com\n8.8.8.8");
    expect(parsed.iocs).toEqual(["evil.com", "8.8.8.8"]);
    expect(parsed.duplicatesRemoved).toBe(1);
  });
});
