/**
 * What a failed sign-in says. The backend's own text is never shown, a wrong
 * password and an unknown account read the same, and a server that cannot be
 * reached is not reported as a wrong password.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";

vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import { AccountApiError, registerAccount, requestPasswordReset, resetPassword } from "@/auth/accountApi";
import { AuthApiError, loginRequest, mfaLoginRequest, refreshRequest } from "@/auth/authApi";
import { AuthProvider } from "@/auth/AuthProvider";
import { describeMfaError } from "@/auth/mfaApi";
import { ApiError, NetworkError } from "@/lib/api";
import { config } from "@/lib/config";
import { LoginPage } from "@/pages/LoginPage";

const WRONG = "Kullanıcı adı veya parola hatalı.";
const UNREACHABLE = "Sunucuya şu an ulaşılamıyor, birazdan tekrar deneyin.";
const CREDENTIALS = { username: "ayse", password: "x" };

function problem(code: string, status: number, detail: string, extra = {}, headers = {}): Response {
  return new Response(JSON.stringify({ type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail, ...extra }), {
    status, headers: { "content-type": "application/problem+json", ...headers },
  });
}
const html = (status: number) => new Response("<h1>Bad gateway</h1>", { status, headers: { "content-type": "text/html" } });

const fetchMock = vi.fn();
beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

async function failure(call: () => Promise<unknown>, answer: Response | Error): Promise<Error> {
  if (answer instanceof Error) fetchMock.mockRejectedValueOnce(answer);
  else fetchMock.mockResolvedValueOnce(answer);
  return call().then(() => { throw new Error("did not fail"); }, (e: Error) => e);
}

describe("password step", () => {
  const login = () => loginRequest(CREDENTIALS);

  it.each(["Invalid username or password.", "User ayse does not exist.", "Account is locked."])(
    "401 always reads the same (%s)", async (detail) => {
      const err = await failure(login, problem("authentication-required", 401, detail));
      expect(err).toBeInstanceOf(AuthApiError);
      expect(err.message).toBe(WRONG);
    });

  it.each([
    ["500", () => problem("internal-error", 500, "Traceback /srv/app")],
    ["502 from a proxy", () => html(502)],
    ["503", () => problem("authentication-unavailable", 503, "store down")],
    ["a refused connection", () => new TypeError("Failed to fetch")],
  ])("%s says the server cannot be reached", async (_name, answer) => {
    const err = await failure(login, answer());
    expect(err).toBeInstanceOf(AuthApiError);
    expect(err.message).toBe(UNREACHABLE);
  });

  it.each([
    ["the Retry-After header", {}, { "Retry-After": "42" }, "42 saniye"],
    ["the body", { retry_after_seconds: 600 }, {}, "10 dakika"],
  ])("429 states the wait from %s", async (_name, extra, headers, wait) => {
    const err = await failure(login, problem("rate-limit", 429, "Too many", extra, headers));
    expect(err.message).toBe(`Çok fazla deneme yapıldı. ${wait} sonra tekrar deneyin.`);
  });

  it("does not wait forever for a server that never answers", async () => {
    vi.useFakeTimers();
    fetchMock.mockImplementation((_url: string, init: RequestInit) => new Promise((_resolve, reject) => {
      init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
    }));
    const result = login().catch((e: Error) => e.message);
    await vi.advanceTimersByTimeAsync(config.requestTimeoutMs + 1);
    expect(await Promise.race([result, Promise.resolve("still waiting")])).toBe(UNREACHABLE);
  });

  it("keeps the code of an unverified e-mail address", async () => {
    const err = await failure(login, problem("email-not-verified", 403, "x"));
    expect((err as AuthApiError).code).toBe("email-not-verified");
  });

  it("is shown on the login page", async () => {
    fetchMock.mockResolvedValueOnce(problem("authentication-required", 401, "no cookie"));
    render(<MemoryRouter><AuthProvider><LoginPage /></AuthProvider></MemoryRouter>);
    await userEvent.type(await screen.findByTestId("login-username"), "ayse");
    await userEvent.type(screen.getByTestId("login-password"), "x");
    fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await userEvent.click(screen.getByTestId("login-submit"));
    expect(await screen.findByRole("alert")).toHaveTextContent(UNREACHABLE);
  });
});

describe("code step", () => {
  const verify = () => mfaLoginRequest("tok", { code: "123456" });

  it("401 names the code, not the password", async () => {
    const err = await failure(verify, problem("authentication-required", 401, "Invalid code for ayse"));
    expect(err.message).toBe("Doğrulama kodu geçersiz veya süresi dolmuş.");
  });

  it("an unreachable server and a rate limit read as in the password step", async () => {
    expect((await failure(verify, html(502))).message).toBe(UNREACHABLE);
    expect((await failure(verify, new TypeError("x"))).message).toBe(UNREACHABLE);
    expect((await failure(verify, problem("rate-limit", 429, "x", {}, { "Retry-After": "30" }))).message).toContain("30 saniye");
  });
});

describe("session refresh", () => {
  it("still passes a network failure on as it is (the refresh coordinator tells it from a refusal)", async () => {
    const err = await failure(refreshRequest, new TypeError("Failed to fetch"));
    expect(err).toBeInstanceOf(TypeError);
  });
});

describe("register and password reset", () => {
  it.each([
    ["register", () => registerAccount({ username: "a", email: "a@b.co", password: "x" })],
    ["forgot password", () => requestPasswordReset("a@b.co")],
    ["reset password", () => resetPassword({ email: "a@b.co", code: "1", new_password: "x" })],
  ])("%s: unreachable server and wait time", async (_name, call) => {
    for (const answer of [html(502), problem("authentication-unavailable", 503, "x"), new TypeError("x")]) {
      const err = await failure(call, answer);
      expect(err).toBeInstanceOf(AccountApiError);
      expect(err.message).toBe(UNREACHABLE);
    }
    expect((await failure(call, problem("rate-limit", 429, "x", {}, { "Retry-After": "3000" }))).message)
      .toBe("Çok fazla deneme yapıldı. 50 dakika sonra tekrar deneyin.");
  });
});

describe("two-factor settings", () => {
  const api = (code: string, status: number, detail: string) =>
    new ApiError(detail, status, { type: `https://errors.ioc-enricher.local/${code}`, title: code, status, detail });

  it("says the server cannot be reached, but keeps the reason setup is not configured", () => {
    expect(describeMfaError(new NetworkError("Backend'e ulaşılamadı."))).toBe(UNREACHABLE);
    expect(describeMfaError(api("internal-error", 500, "Traceback"))).toBe(UNREACHABLE);
    expect(describeMfaError(api("mfa-unavailable", 503, "Yapılandırılmamış."))).toBe("Yapılandırılmamış.");
    expect(describeMfaError(api("invalid-current-password", 403, "Mevcut parola hatalı."))).toBe("Mevcut parola hatalı.");
  });
});
