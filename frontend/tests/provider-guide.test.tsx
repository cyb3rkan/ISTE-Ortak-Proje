/**
 * "Key nasıl alınır?" guide pages (`/settings/api-keys/guides/:providerId`).
 */
import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router";

import { PROVIDERS } from "@/lib/providerCatalog";
import { PROVIDER_GUIDES } from "@/lib/providerGuides";
import { ProviderGuidePage } from "@/pages/ProviderGuidePage";

function renderGuide(id: string) {
  render(
    <MemoryRouter initialEntries={[`/settings/api-keys/guides/${id}`]}>
      <Routes>
        <Route path="/settings/api-keys/guides/:providerId" element={<ProviderGuidePage />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("ProviderGuidePage", () => {
  it("shows the verified Shodan steps and its official links", () => {
    renderGuide("shodan");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Shodan API key nasıl alınır?");
    const steps = within(screen.getByTestId("provider-guide-steps")).getAllByRole("listitem");
    expect(steps).toHaveLength(PROVIDER_GUIDES.shodan!.steps.length);
    const account = screen.getByRole("link", { name: /Shodan hesap sayfası/ });
    expect(account).toHaveAttribute("href", "https://account.shodan.io");
    expect(account).toHaveAttribute("target", "_blank");
    expect(account).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByRole("link", { name: /Resmî API dokümantasyonu/ })).toHaveAttribute(
      "href", "https://developer.shodan.io/api",
    );
  });

  it("guesses no steps for a provider without a verified guide", () => {
    renderGuide("virustotal");
    expect(screen.getByTestId("provider-guide-missing")).toBeInTheDocument();
    expect(screen.queryByTestId("provider-guide-steps")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Resmî API dokümantasyonu/ })).toHaveAttribute(
      "href", "https://developers.virustotal.com/reference/overview",
    );
  });

  it("an unknown provider is a 404", () => {
    renderGuide("not-a-provider");
    expect(screen.getByText("404")).toBeInTheDocument();
  });

  it("every provider has an https documentation link", () => {
    for (const p of PROVIDERS) expect(p.docsUrl).toMatch(/^https:\/\//);
  });
});
