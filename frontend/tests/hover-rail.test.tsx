/**
 * Hover rail (approved mockup v6): on desktop the "Primary" navigation is a
 * narrow icon rail that widens over the content on hover / keyboard focus.
 * Labels are hidden visually only, never removed, so every link keeps its
 * accessible name; icons are decorative.
 */
import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue, AuthUser } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { Icon } from "@/components/common/Icon";
import { Sidebar } from "@/components/layout/Sidebar";

function renderRail(account: AuthUser | null, path = "/analyze") {
  const value: AuthContextValue = {
    status: account ? "authenticated" : "anonymous", user: account,
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => null,
  };
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthContext.Provider value={value}><Sidebar /></AuthContext.Provider>
    </MemoryRouter>,
  );
}

const USER: AuthUser = { username: "ayse", role: "user", email: "a@example.com", email_verified: true };

describe("hover rail", () => {
  it("is a collapsible Primary navigation with the brand", () => {
    renderRail(USER);
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(nav).toHaveAttribute("data-rail", "collapsible");
    expect(within(nav).getByText("IOC Enricher")).toBeInTheDocument();
  });

  it("keeps every link's accessible name and shows a decorative icon", () => {
    renderRail(USER);
    const nav = screen.getByRole("navigation", { name: "Primary" });
    for (const name of ["Kontrol Paneli", "Analiz", "Toplu", "Provider'lar", "Cache", "API Key'lerim", "Hesabım", "Güvenlik"]) {
      const link = within(nav).getByRole("link", { name });
      const svg = link.querySelector("svg");
      expect(svg).not.toBeNull();
      expect(svg).toHaveAttribute("aria-hidden", "true");
    }
  });

  it("marks the current page", () => {
    renderRail(USER, "/analyze");
    expect(screen.getByRole("link", { name: "Analiz" })).toHaveAttribute("aria-current", "page");
  });

  it("shows Kullanıcılar to managers only", () => {
    const { unmount } = renderRail(USER);
    expect(screen.queryByRole("link", { name: "Kullanıcılar" })).not.toBeInTheDocument();
    unmount();
    renderRail({ username: "boss", role: "admin" });
    expect(screen.getByRole("link", { name: "Kullanıcılar" })).toHaveAttribute("href", "/admin/users");
  });

  it("offers no reports list (there is no backend endpoint for one)", () => {
    renderRail(USER);
    expect(screen.queryByRole("link", { name: /Raporlar/ })).not.toBeInTheDocument();
  });
});

describe("Icon", () => {
  it("renders a decorative 24x24 line icon", () => {
    const { container } = render(<Icon name="search" className="h-4 w-4" />);
    const svg = container.querySelector("svg")!;
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(svg).toHaveAttribute("viewBox", "0 0 24 24");
    expect(svg).toHaveAttribute("stroke", "currentColor");
    expect(svg).toHaveClass("h-4", "w-4");
  });
});
