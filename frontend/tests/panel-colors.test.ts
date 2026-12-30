/**
 * Yönetici panellerinin renkleri: metin kontrastı WCAG AA (4,5) ve Yönetici
 * turkuazının SOC etiketinin mavisinden ayrılması. Risk / hata renkleri panel
 * kurallarında geçmemelidir.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync("src/styles/globals.css", "utf8");
const shared = readFileSync("src/components/admin/adminShared.tsx", "utf8");

type Rgb = readonly [number, number, number];

function hex(value: string): Rgb {
  const n = Number.parseInt(value.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function luminance(rgb: Rgb): number {
  const [r, g, b] = rgb.map((c) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

function over(top: Rgb, alpha: number, base: Rgb): Rgb {
  const mix = (i: 0 | 1 | 2) => top[i] * alpha + base[i] * (1 - alpha);
  return [mix(0), mix(1), mix(2)];
}

function hue([r, g, b]: Rgb): number {
  const max = Math.max(r, g, b);
  const d = max - Math.min(r, g, b);
  const h = max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4;
  return (h * 60 + 360) % 360;
}

function panel(name: string): Record<string, string> {
  const block = new RegExp(`\\[data-panel="${name}"\\] \\{([^}]*)\\}`).exec(css)?.[1] ?? "";
  return Object.fromEntries([...block.matchAll(/(--[\w-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2]]));
}

// The lightest surface the panels put text on.
const SURFACE = hex("#1c1c3a");
const WHITE = hex("#ffffff");
// Tailwind's teal-300 and blue-300 / -400, used by the role labels.
const TEAL = hex("#5eead4");
const BLUE = hex("#93c5fd");

describe.each(["manager", "system"])("%s paneli", (name) => {
  const vars = panel(name);
  const rgb = vars["--accent-rgb"].split(" ").map(Number) as unknown as Rgb;

  it("metinler AA kontrastını karşılar", () => {
    expect(contrast(hex(vars["--accent-soft"]), SURFACE)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(hex(vars["--color-accent"]), SURFACE)).toBeGreaterThanOrEqual(4.5);
    // role label: soft text on the accent tint
    expect(contrast(hex(vars["--accent-soft"]), over(rgb, 0.15, SURFACE))).toBeGreaterThanOrEqual(4.5);
    // white text on both ends of the main button
    expect(contrast(WHITE, hex(vars["--button-from"]))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(WHITE, hex(vars["--button-to"]))).toBeGreaterThanOrEqual(4.5);
  });

  it("yalnızca vurgu renklerini değiştirir", () => {
    const allowed = /^--(color-accent(-muted)?|accent-(rgb|soft|line-from|line-to)|button-(from|to))$/;
    for (const key of Object.keys(vars)) expect(key).toMatch(allowed);
  });
});

describe("rol etiketleri", () => {
  it("Yönetici turkuaz, SOC mavi; ikisi de okunur ve tonları ayrıdır", () => {
    expect(shared).toMatch(/admin: "[^"]*text-teal-300"/);
    expect(shared).toMatch(/analyst: "[^"]*text-blue-300"/);
    expect(contrast(TEAL, over(hex("#2dd4bf"), 0.15, SURFACE))).toBeGreaterThanOrEqual(4.5);
    expect(contrast(BLUE, over(hex("#60a5fa"), 0.1, SURFACE))).toBeGreaterThanOrEqual(4.5);
    expect(Math.abs(hue(TEAL) - hue(BLUE))).toBeGreaterThan(35);
  });

  it("iki panelin renkleri birbirinden uzaktır", () => {
    const a = hue(hex(panel("manager")["--color-accent"]));
    const b = hue(hex(panel("system")["--color-accent"]));
    expect(Math.abs(a - b)).toBeGreaterThan(90);
  });
});
