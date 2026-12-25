/**
 * Theme foundation of the "Komuta Merkezi" redesign
 * (docs/superpowers/specs/2026-11-09-ui-redesign-design.md).
 *
 * The look is carried by global tokens and utilities, so every page adopts
 * it: a layered gradient backdrop, glass surfaces with a fading gradient
 * border, gradient-coloured values and bars, fading dividers. Fonts are
 * bundled (the nginx CSP allows only same-origin fonts), so the stylesheet
 * must not reference any external URL.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const css = readFileSync(resolve(process.cwd(), "src/styles/globals.css"), "utf-8");
const main = readFileSync(resolve(process.cwd(), "src/main.tsx"), "utf-8");

describe("theme foundation", () => {
  it.each([
    "glass", "glass-strong", "gradient-border", "divider-fade", "divider-fade-y",
    "text-grad-red", "text-grad-orange", "text-grad-yellow", "text-grad-green", "text-grad-indigo",
    "bar-grad-red", "bar-grad-orange", "bar-grad-yellow", "bar-grad-green", "bar-grad-indigo",
    "kbd",
  ])("defines the %s utility", (name) => {
    expect(css).toMatch(new RegExp(`@utility ${name} \\{`));
  });

  it("uses the approved layered backdrop colours", () => {
    for (const colour of ["#2a2470", "#0f3b4f", "#1b1238", "#0a0a14"]) {
      expect(css.toLowerCase()).toContain(colour);
    }
  });

  it("bundles Inter and JetBrains Mono instead of loading fonts from the web", () => {
    expect(css).toMatch(/--font-sans:\s*"Inter Variable"/);
    expect(css).toMatch(/--font-mono:\s*"JetBrains Mono Variable"/);
    expect(main).toContain("@fontsource-variable/inter");
    expect(main).toContain("@fontsource-variable/jetbrains-mono");
    expect(css).not.toMatch(/https?:\/\//);
  });

  it("respects reduced motion", () => {
    expect(css).toContain("prefers-reduced-motion");
  });
});

describe("printing a report", () => {
  it("hides the app shell and the report table of contents", () => {
    const print = css.slice(css.indexOf("@media print"));
    expect(css).toContain("@media print");
    for (const selector of ['[data-rail]', '.report-toc', 'nav[aria-label="Ana navigasyon (mobil)"]']) {
      expect(print).toContain(selector);
    }
  });
});

describe("text contrast", () => {
  // WCAG relative luminance of a #rrggbb colour.
  function luminance(hex: string): number {
    const [r, g, b] = [1, 3, 5].map((i) => {
      const c = parseInt(hex.slice(i, i + 2), 16) / 255;
      return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  const ratio = (a: string, b: string) => {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05);
  };

  it("keeps the muted hint text (slate-500) at WCAG AA on the backdrop", () => {
    const slate500 = css.match(/--color-slate-500:\s*(#[0-9a-fA-F]{6})/)?.[1];
    expect(slate500).toBeDefined();
    expect(ratio(slate500!, "#121228")).toBeGreaterThanOrEqual(4.5);
  });
});
