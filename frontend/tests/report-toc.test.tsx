/**
 * Saved report as a document (design H): a table of contents beside the
 * report whose links jump to stable section ids; every listed section exists.
 * Existing report behaviour (copy / download, role views) is covered by
 * report-page.test.tsx and stays unchanged.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";
import type { ReactNode } from "react";

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { ReportPage } from "@/pages/ReportPage";

const REPORT_ID = "11111111-1111-4111-8111-111111111111";
const TOR = JSON.parse(
  readFileSync(resolve(process.cwd(), "e2e/fixtures/scoring-dtos.json"), "utf-8"),
).tor;

function AuthAs({ role, children }: { role: string; children: ReactNode }) {
  const value: AuthContextValue = {
    status: "authenticated", user: { username: "tester", role },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => null,
  };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

function renderReport(role: string, content: unknown = TOR, format = "json") {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(
    JSON.stringify({ report_id: REPORT_ID, format, metadata: {}, content }),
    { status: 200, headers: { "content-type": "application/json" } },
  )));
  return render(
    <MemoryRouter initialEntries={[`/reports/${REPORT_ID}`]}>
      <AuthAs role={role}>
        <Routes><Route path="/reports/:reportId" element={<ReportPage />} /></Routes>
      </AuthAs>
    </MemoryRouter>,
  );
}

beforeEach(() => vi.unstubAllGlobals());
afterEach(() => vi.unstubAllGlobals());

describe("report table of contents", () => {
  it.each(["analyst", "user"])("links every section of the %s report to an existing id", async (role) => {
    const { container } = renderReport(role);
    const toc = await screen.findByRole("navigation", { name: "Rapor içindekiler" });
    const links = within(toc).getAllByRole("link");
    expect(links.map((a) => a.getAttribute("href"))).toEqual(
      expect.arrayContaining(["#rapor-ozet", "#rapor-risk", "#rapor-provider", "#rapor-ai"]),
    );
    for (const link of links) {
      const id = link.getAttribute("href")!.slice(1);
      expect(container.querySelector(`#${id}`)).not.toBeNull();
    }
  });

  it("lists MITRE when the report has techniques", async () => {
    renderReport("analyst");
    const toc = await screen.findByRole("navigation", { name: "Rapor içindekiler" });
    expect(within(toc).getByRole("link", { name: "MITRE ATT&CK" })).toHaveAttribute("href", "#rapor-mitre");
  });

  it("follows the SOC report's reading order for analysts", async () => {
    renderReport("analyst");
    const toc = await screen.findByRole("navigation", { name: "Rapor içindekiler" });
    expect(within(toc).getAllByRole("link").map((l) => l.getAttribute("href"))).toEqual([
      "#rapor-ozet", "#rapor-soc", "#rapor-mitre", "#rapor-risk", "#rapor-provider", "#rapor-ai", "#rapor-ham",
    ]);
    expect(within(toc).getByRole("link", { name: "SOC bulguları" })).toBeInTheDocument();
  });

  it("lists the raw content for analysts only", async () => {
    renderReport("analyst");
    let toc = await screen.findByRole("navigation", { name: "Rapor içindekiler" });
    expect(within(toc).getByRole("link", { name: "Ham içerik" })).toHaveAttribute("href", "#rapor-ham");
    cleanup();
    vi.unstubAllGlobals();
    renderReport("user");
    toc = await screen.findByRole("navigation", { name: "Rapor içindekiler" });
    expect(within(toc).queryByRole("link", { name: "Ham içerik" })).not.toBeInTheDocument();
  });

  it("shows no table of contents for a plain-text report", async () => {
    renderReport("analyst", "# Heading", "markdown");
    await screen.findByTestId("report-download");
    expect(screen.queryByRole("navigation", { name: "Rapor içindekiler" })).not.toBeInTheDocument();
  });
});
