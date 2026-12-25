/**
 * "Son analizlerim": tab-scoped (sessionStorage), per user, never sent to the
 * server, cleared on logout. Stored data is treated as untrusted.
 */
import { beforeEach, describe, expect, it } from "vitest";

import {
  MAX_RECENT,
  clearAllRecent,
  clearRecent,
  pushRecent,
  readRecent,
  recentStorageKey,
} from "@/lib/recentAnalyses";

const entry = (ioc: string, at = 1000) => ({ ioc, iocType: "ipv4", level: "HIGH", score: 70, at });

beforeEach(() => sessionStorage.clear());

describe("recent analyses", () => {
  it("keeps the newest first, de-duplicates by IOC and caps the list", () => {
    for (let i = 0; i < MAX_RECENT + 3; i++) pushRecent("ayse", entry(`10.0.0.${i}`, i));
    pushRecent("ayse", entry("10.0.0.5", 999));
    const list = readRecent("ayse");
    expect(MAX_RECENT).toBe(8);
    expect(list).toHaveLength(MAX_RECENT);
    expect(list[0]).toMatchObject({ ioc: "10.0.0.5", at: 999 });
    expect(list.filter((e) => e.ioc === "10.0.0.5")).toHaveLength(1);
  });

  it("keeps users apart", () => {
    pushRecent("ayse", entry("1.1.1.1"));
    expect(readRecent("mehmet")).toEqual([]);
    expect(readRecent("ayse")).toHaveLength(1);
  });

  it("ignores corrupt or foreign data", () => {
    sessionStorage.setItem(recentStorageKey("ayse"), "{not json");
    expect(readRecent("ayse")).toEqual([]);
    sessionStorage.setItem(
      recentStorageKey("ayse"),
      JSON.stringify([
        entry("8.8.8.8"),
        { ioc: 42, iocType: "ipv4", level: "HIGH", score: 1, at: 1 },
        { ...entry("x"), level: "<script>" },
        { ...entry("y".repeat(3000)) },
        null,
      ]),
    );
    expect(readRecent("ayse").map((e) => e.ioc)).toEqual(["8.8.8.8"]);
  });

  it("clears one user, or every user on logout, without touching other keys", () => {
    pushRecent("ayse", entry("1.1.1.1"));
    pushRecent("mehmet", entry("2.2.2.2"));
    sessionStorage.setItem("unrelated", "keep");
    clearRecent("ayse");
    expect(readRecent("ayse")).toEqual([]);
    expect(readRecent("mehmet")).toHaveLength(1);
    clearAllRecent();
    expect(readRecent("mehmet")).toEqual([]);
    expect(sessionStorage.getItem("unrelated")).toBe("keep");
  });
});
