/** The integration suite may not reach a provider: every spec must use the guarded `test`. */
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const DIR = resolve(process.cwd(), "e2e-integration");
const specs = readdirSync(DIR).filter((f) => f.endsWith(".spec.ts"));

describe("integration specs", () => {
  it("finds the specs", () => expect(specs.length).toBeGreaterThan(0));
  it.each(specs)("%s imports from ./fixtures", (file) => {
    const source = readFileSync(resolve(DIR, file), "utf-8");
    expect(source).toContain('from "./fixtures"');
    expect(source).not.toContain('from "@playwright/test"');
  });
});
