/**
 * Login form validation (accessibility review U2) and document language (U1).
 *
 * Before: the form was `noValidate` with no client check, so an empty form
 * was POSTed (a wasted login rate-limit unit) and the 422 came back as one
 * generic message with no field marked invalid and focus left on <body>.
 *
 * Now empty fields are caught before any request: each gets its own message,
 * `aria-invalid` and `aria-describedby`, and focus moves to the first invalid
 * field. A server 422 naming a field is shown on that field as well.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import { AuthProvider } from "@/auth/AuthProvider";
import { LoginPage } from "@/pages/LoginPage";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function loginCalls(fetchMock: ReturnType<typeof vi.fn>): unknown[][] {
  return fetchMock.mock.calls.filter(([url]) => String(url).includes("/auth/login"));
}

async function renderLogin() {
  render(
    <MemoryRouter initialEntries={["/login"]}>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/" element={<div>home</div>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
  await waitFor(() => expect(screen.getByTestId("login-submit")).toBeEnabled());
}

/** The text of the elements an input's aria-describedby points at. */
function description(input: HTMLElement): string {
  const ids = (input.getAttribute("aria-describedby") ?? "").split(/\s+/).filter(Boolean);
  return ids.map((id) => document.getElementById(id)?.textContent ?? "").join(" ");
}

describe("login form validation", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    // Silent refresh on mount: no session.
    fetchMock.mockResolvedValue(jsonResponse({ detail: "no cookie" }, 401));
    vi.stubGlobal("fetch", fetchMock);
    document.cookie = "";
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("does not send an empty form and marks both fields invalid", async () => {
    await renderLogin();
    await userEvent.click(screen.getByTestId("login-submit"));

    const username = screen.getByTestId("login-username");
    const password = screen.getByTestId("login-password");
    expect(loginCalls(fetchMock)).toHaveLength(0);
    expect(username).toHaveAttribute("aria-invalid", "true");
    expect(password).toHaveAttribute("aria-invalid", "true");
    expect(description(username)).toMatch(/kullanıcı adı.*e-posta/i);
    expect(description(password)).toMatch(/parola/i);
    expect(username).toHaveFocus();
  });

  it("treats a whitespace-only username as empty", async () => {
    await renderLogin();
    await userEvent.type(screen.getByTestId("login-username"), "   ");
    await userEvent.type(screen.getByTestId("login-password"), "secret-pass");
    await userEvent.click(screen.getByTestId("login-submit"));

    expect(loginCalls(fetchMock)).toHaveLength(0);
    expect(screen.getByTestId("login-username")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByTestId("login-password")).not.toHaveAttribute("aria-invalid");
  });

  it("moves focus to the first invalid field", async () => {
    await renderLogin();
    await userEvent.type(screen.getByTestId("login-username"), "analyst");
    await userEvent.click(screen.getByTestId("login-submit"));

    expect(loginCalls(fetchMock)).toHaveLength(0);
    expect(screen.getByTestId("login-username")).not.toHaveAttribute("aria-invalid");
    expect(screen.getByTestId("login-password")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByTestId("login-password")).toHaveFocus();
  });

  it("clears a field's error once the user edits it", async () => {
    await renderLogin();
    await userEvent.click(screen.getByTestId("login-submit"));
    await userEvent.type(screen.getByTestId("login-username"), "a");

    const username = screen.getByTestId("login-username");
    expect(username).not.toHaveAttribute("aria-invalid");
    expect(description(username)).toBe("");
    expect(screen.getByTestId("login-password")).toHaveAttribute("aria-invalid", "true");
  });

  it("shows a server 422 on the field it names", async () => {
    fetchMock.mockImplementation(async (url: unknown) =>
      String(url).includes("/auth/login")
        ? jsonResponse(
            {
              type: "https://errors.ioc-enricher.local/request-validation",
              title: "Validation error",
              status: 422,
              detail: "Bir veya daha fazla alan doğrulamadan geçemedi.",
              errors: [{ loc: ["body", "password"], msg: "String should have at most 256 characters", type: "string_too_long" }],
            },
            422,
          )
        : jsonResponse({ detail: "no cookie" }, 401),
    );
    await renderLogin();
    await userEvent.type(screen.getByTestId("login-username"), "analyst");
    await userEvent.type(screen.getByTestId("login-password"), "x");
    await userEvent.click(screen.getByTestId("login-submit"));

    const password = screen.getByTestId("login-password");
    await waitFor(() => expect(password).toHaveAttribute("aria-invalid", "true"));
    expect(description(password)).toMatch(/parola/i);
    expect(screen.getByTestId("login-username")).not.toHaveAttribute("aria-invalid");
    expect(password).toHaveFocus();
  });

  it("sends a filled form", async () => {
    await renderLogin();
    await userEvent.type(screen.getByTestId("login-username"), "analyst");
    await userEvent.type(screen.getByTestId("login-password"), "secret-pass");
    await userEvent.click(screen.getByTestId("login-submit"));

    await waitFor(() => expect(loginCalls(fetchMock)).toHaveLength(1));
  });
});

describe("document language", () => {
  it("declares Turkish, the language of the interface", () => {
    const html = readFileSync(resolve(process.cwd(), "index.html"), "utf-8");
    expect(html).toMatch(/<html[^>]*\blang="tr"/);
  });
});
