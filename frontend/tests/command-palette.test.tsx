/**
 * Command palette (Spotlight, design D) and keyboard shortcuts.
 *
 *  - Ctrl/⌘+K opens it from anywhere, even while typing in a field.
 *  - Text that looks like an indicator is offered first as "Analiz et: …";
 *    choosing it opens /analyze with an intent to run that analysis.
 *  - Other text filters the pages of the navigation.
 *  - Esc closes it and gives focus back to where the user was.
 *  - Single-letter shortcuts never fire while the user types in a field.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, renderHook, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import type { AuthContextValue } from "@/auth/authTypes";
import { AuthContext } from "@/auth/useAuth";
import { CommandPaletteProvider, useCommandPalette } from "@/components/command/CommandPalette";
import { useHotkeys } from "@/hooks/useHotkeys";

function Where() {
  const location = useLocation();
  return (
    <output data-testid="where">
      {location.pathname}|{JSON.stringify(location.state ?? null)}
    </output>
  );
}

function OpenButton() {
  const { open } = useCommandPalette();
  return <button type="button" onClick={open}>Ara</button>;
}

function renderApp() {
  const auth: AuthContextValue = {
    status: "authenticated",
    user: { username: "ayse", role: "user", email: "a@example.com", email_verified: true },
    login: async () => undefined, logout: async () => undefined, getAccessToken: () => null,
  };
  return render(
    <MemoryRouter initialEntries={["/"]}>
      <AuthContext.Provider value={auth}>
        <CommandPaletteProvider>
          <label htmlFor="field">Alan</label>
          <input id="field" />
          <OpenButton />
          <Routes>
            <Route path="*" element={<Where />} />
          </Routes>
        </CommandPaletteProvider>
      </AuthContext.Provider>
    </MemoryRouter>,
  );
}

afterEach(() => vi.restoreAllMocks());

describe("command palette", () => {
  it("opens with Ctrl+K even while a field has focus", async () => {
    renderApp();
    screen.getByLabelText("Alan").focus();
    await userEvent.keyboard("{Control>}k{/Control}");
    expect(screen.getByRole("dialog", { name: "Komut paleti" })).toBeInTheDocument();
    expect(screen.getByRole("combobox")).toHaveFocus();
  });

  it("opens with ⌘+K too", async () => {
    renderApp();
    await userEvent.keyboard("{Meta>}k{/Meta}");
    expect(screen.getByRole("dialog", { name: "Komut paleti" })).toBeInTheDocument();
  });

  it("offers an indicator first and opens the analysis for it", async () => {
    renderApp();
    await userEvent.keyboard("{Control>}k{/Control}");
    await userEvent.type(screen.getByRole("combobox"), "185.220.101.1");
    const first = screen.getAllByRole("option")[0];
    expect(first).toHaveTextContent("Analiz et: 185.220.101.1");
    expect(first).toHaveAttribute("aria-selected", "true");
    await userEvent.keyboard("{Enter}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByTestId("where")).toHaveTextContent(
      '/analyze|{"intent":{"ioc":"185.220.101.1","autorun":true}}',
    );
  });

  it("filters the pages and navigates to the chosen one", async () => {
    renderApp();
    await userEvent.keyboard("{Control>}k{/Control}");
    await userEvent.type(screen.getByRole("combobox"), "api");
    expect(screen.getAllByRole("option")[0]).toHaveTextContent("API Key'lerim");
    await userEvent.keyboard("{Enter}");
    expect(screen.getByTestId("where")).toHaveTextContent("/settings/api-keys|null");
  });

  it("moves the selection with the arrow keys", async () => {
    renderApp();
    await userEvent.click(screen.getByRole("button", { name: "Ara" }));
    const options = screen.getAllByRole("option");
    expect(options[0]).toHaveAttribute("aria-selected", "true");
    await userEvent.keyboard("{ArrowDown}");
    expect(screen.getAllByRole("option")[1]).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("combobox")).toHaveAttribute(
      "aria-activedescendant", screen.getAllByRole("option")[1].id,
    );
  });

  it("closes with Esc and restores focus", async () => {
    renderApp();
    const field = screen.getByLabelText("Alan");
    field.focus();
    await userEvent.keyboard("{Control>}k{/Control}");
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(field).toHaveFocus();
  });
});

describe("useHotkeys", () => {
  it("ignores single-letter shortcuts typed in a field, fires them elsewhere", () => {
    const onT = vi.fn();
    renderHook(() => useHotkeys({ t: onT }));
    const input = document.createElement("input");
    document.body.appendChild(input);
    act(() => { fireEvent.keyDown(input, { key: "t" }); });
    expect(onT).not.toHaveBeenCalled();
    act(() => { fireEvent.keyDown(document.body, { key: "t" }); });
    expect(onT).toHaveBeenCalledTimes(1);
    act(() => { fireEvent.keyDown(document.body, { key: "t", ctrlKey: true }); });
    expect(onT).toHaveBeenCalledTimes(1);
    input.remove();
  });
});
