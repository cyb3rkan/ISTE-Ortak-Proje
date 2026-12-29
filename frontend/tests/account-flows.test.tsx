/**
 * Normal uygulama hesap akışları — kayıt, e-posta doğrulama, parola sıfırlama,
 * doğrulanmamış giriş. Sözleşme: docs/tr/security/accounts-api-contract.md.
 *
 * `fetch` her testte stub'lanır; sahte başarı yoktur — UI yalnızca stub'lanan
 * gerçek HTTP yanıtına göre davranır.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";

// Deterministic: always exercise the jwt-mode AuthProvider (silent refresh on
// mount), independent of the developer's local VITE_AUTH_MODE.
vi.mock("@/lib/config", async () => {
  const actual = await vi.importActual<typeof import("@/lib/config")>("@/lib/config");
  return { ...actual, config: { ...actual.config, authMode: "jwt" } };
});

import {
  AccountApiError,
  fetchRegistrationStatus,
  problemCode,
  registerAccount,
  resendVerification,
} from "@/auth/accountApi";
import { passwordRequirements, validatePassword } from "@/auth/accountValidation";
import { AuthProvider } from "@/auth/AuthProvider";
import { roleLabel } from "@/auth/roleLabels";
import { resolveReportAudience } from "@/components/report/reportAudience";
import { ForgotPasswordPage } from "@/pages/ForgotPasswordPage";
import { LoginPage } from "@/pages/LoginPage";
import { RegisterPage } from "@/pages/RegisterPage";
import { ResetPasswordPage } from "@/pages/ResetPasswordPage";
import { VerifyEmailPage } from "@/pages/VerifyEmailPage";

const ERR = "https://errors.ioc-enricher.local";

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function problem(code: string, status: number, detail = "ayrıntı", extra: Record<string, unknown> = {}, headers: Record<string, string> = {}): Response {
  return new Response(
    JSON.stringify({ type: `${ERR}/${code}`, title: code, status, detail, ...extra }),
    { status, headers: { "content-type": "application/problem+json", ...headers } },
  );
}

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider>
        <Routes>
          <Route path="/" element={<div>panel</div>} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/verify-email" element={<VerifyEmailPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/reset-password" element={<ResetPasswordPage />} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

function lastCall(fetchMock: ReturnType<typeof vi.fn>, suffix: string): [string, RequestInit] {
  const call = [...fetchMock.mock.calls].reverse().find(([url]) => String(url).endsWith(suffix));
  if (!call) throw new Error(`no request to ${suffix}`);
  return call as [string, RequestInit];
}

const fetchMock = vi.fn();
/** Responses for non-refresh requests, consumed in order. */
let responses: Array<Response | Error> = [];

function queue(response: Response | Error): void {
  responses.push(response);
}

/** Requests other than the AuthProvider's silent refresh. */
function accountCalls(): string[] {
  return fetchMock.mock.calls.map((c) => String(c[0])).filter((u) => !u.endsWith("/auth/refresh"));
}

beforeEach(() => {
  responses = [];
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (url: string) => {
    // No refresh cookie: the visitor is anonymous.
    if (String(url).endsWith("/auth/refresh")) return problem("authentication-required", 401);
    const next = responses.shift();
    if (!next) throw new Error(`unexpected request: ${String(url)}`);
    if (next instanceof Error) throw next;
    return next;
  });
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("accountApi", () => {
  it("register role alanı göndermez, yalnızca user/analyst talebi gönderir ve cookie eklenmez", async () => {
    queue(json({ status: "verification_pending", email_delivery: "configured" }, 202));
    const extra = {
      username: "ayse", email: "ayse@example.com", password: "x".repeat(12),
      role: "admin", requested_role: "admin",
    };
    const result = await registerAccount(extra as never);

    const [url, init] = lastCall(fetchMock, "/api/v1/auth/register");
    expect(url).toMatch(/\/api\/v1\/auth\/register$/);
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("omit");
    expect(JSON.parse(String(init.body))).toEqual({
      username: "ayse",
      email: "ayse@example.com",
      password: "x".repeat(12),
      // "admin" can never be requested: anything but "analyst" sends no
      // request at all (the backend default is "user").
    });
    expect(new Headers(init.headers).has("Authorization")).toBe(false);
    expect(result.email_delivery).toBe("configured");
  });

  it("bilinmeyen email_delivery değeri 'gönderildi' iddiasına yol açmaz", async () => {
    queue(json({ status: "accepted" }, 202));
    expect((await resendVerification("a@b.co")).email_delivery).toBe("not_configured");
  });

  it("RFC 7807 type kodunu ayrıştırır", () => {
    expect(problemCode(`${ERR}/email-not-verified`)).toBe("email-not-verified");
    expect(problemCode(`${ERR}/rate-limit/`)).toBe("rate-limit");
    expect(problemCode(undefined)).toBeNull();
  });

  it("429 Retry-After süresini mesaja yansıtır", async () => {
    queue(problem("rate-limit", 429, "x", {}, { "Retry-After": "42" }));
    const err = await resendVerification("a@b.co").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AccountApiError);
    expect((err as AccountApiError).code).toBe("rate-limit");
    expect((err as AccountApiError).message).toContain("42 saniye");
  });

  it("5xx detail metnini ve ham gövdeyi kullanıcıya göstermez", async () => {
    queue(problem("internal-error", 500, "Traceback secret path /srv/app"));
    const err = (await fetchRegistrationStatus().catch((e: unknown) => e)) as AccountApiError;
    expect(err.message).not.toContain("Traceback");
    expect(err.message).toBe("Sunucuya şu an ulaşılamıyor, birazdan tekrar deneyin.");
  });

  it("ağ hatasını anlaşılır mesajla bildirir", async () => {
    queue(new TypeError("Failed to fetch"));
    const err = (await fetchRegistrationStatus().catch((e: unknown) => e)) as AccountApiError;
    expect(err.code).toBe("network");
    expect(err.message).toBe("Sunucuya şu an ulaşılamıyor, birazdan tekrar deneyin.");
  });
});

describe("parola politikası (sözleşme: 12–128, kişisel bilgi içermez)", () => {
  it("kullanıcı adını veya e-posta yerel kısmını içeren parolayı reddeder", () => {
    expect(validatePassword("ayse-cok-guclu-123", { username: "ayse" })).not.toBeNull();
    expect(validatePassword("Zz-ayse.k-99999", { email: "ayse.k@example.com" })).not.toBeNull();
    expect(validatePassword("kisa1", {})).not.toBeNull();
    expect(validatePassword("x".repeat(129), {})).not.toBeNull();
    expect(validatePassword("Gu7lu-ve-uzun-parola", { username: "ayse", email: "ayse@example.com" })).toBeNull();
    expect(passwordRequirements("            ").find((r) => r.id === "length")?.met).toBe(false);
  });
});

describe("roller", () => {
  it("roller Normal Kullanıcı / SOC Ekip Üyesi / Yönetici olarak gösterilir; admin teknik raporu görür", () => {
    expect(roleLabel("user")).toBe("Normal Kullanıcı");
    expect(roleLabel("analyst")).toBe("SOC Ekip Üyesi");
    expect(roleLabel("admin")).toBe("Yönetici");
    expect(resolveReportAudience("user")).toBe("everyday");
    expect(resolveReportAudience("admin")).toBe("analyst");
    expect(resolveReportAudience("analyst")).toBe("analyst");
  });
});

describe("RegisterPage", () => {
  it("kayıt kapalıysa (404 http-404) formu göstermez", async () => {
    queue(problem("http-404", 404));
    renderAt("/register");
    expect(await screen.findByTestId("register-status-error")).toHaveTextContent(/kaydı şu anda kapalı/i);
    expect(screen.queryByTestId("register-submit")).not.toBeInTheDocument();
  });

  it("registration_enabled=false ise kapalı mesajı gösterir", async () => {
    queue(json({ registration_enabled: false, email_delivery: "configured" }));
    renderAt("/register");
    expect(await screen.findByTestId("register-closed")).toBeInTheDocument();
    expect(screen.queryByTestId("register-submit")).not.toBeInTheDocument();
  });

  it("yalnızca Normal Kullanıcı / SOC Ekip Üyesi seçeneği sunar ve başarıda doğrulama ekranına geçer", async () => {
    queue(json({ registration_enabled: true, email_delivery: "configured" }));
    renderAt("/register");
    await screen.findByTestId("register-submit");

    const radios = screen.getAllByRole("radio");
    expect(radios.map((r) => (r as HTMLInputElement).value)).toEqual(["user", "analyst"]);
    expect(screen.getByRole("radio", { name: /^Normal Kullanıcı/ })).toBeChecked();
    expect(screen.queryByRole("radio", { name: /Yönetici/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();

    await userEvent.type(screen.getByTestId("register-username"), "ayse");
    await userEvent.type(screen.getByTestId("register-email"), "ayse@example.com");
    await userEvent.type(screen.getByTestId("register-password"), "Gu7lu-ve-uzun-parola");
    await userEvent.type(screen.getByTestId("register-password-confirm"), "Gu7lu-ve-uzun-parola");

    queue(json({ status: "verification_pending", email_delivery: "configured" }, 202));
    await userEvent.click(screen.getByTestId("register-submit"));

    const notice = await screen.findByTestId("verify-arrival-notice");
    expect(notice).toHaveTextContent("ayse@example.com");
    expect(notice).toHaveTextContent(/gelen 8 haneli/);
    expect(screen.getByTestId("verify-email")).toHaveValue("ayse@example.com");
    const sent = JSON.parse(String(lastCall(fetchMock, "/auth/register")[1].body));
    expect(sent).not.toHaveProperty("role");
    expect(sent).not.toHaveProperty("requested_role");
  });

  it("SOC Ekip Üyesi seçimi yalnızca talep olarak gönderilir", async () => {
    queue(json({ registration_enabled: true, email_delivery: "configured" }));
    renderAt("/register");
    await screen.findByTestId("register-submit");
    expect(screen.getByTestId("register-account-type")).toHaveTextContent(/yönetici onayından sonra/);

    await userEvent.click(screen.getByRole("radio", { name: /^SOC Ekip Üyesi/ }));
    await userEvent.type(screen.getByTestId("register-username"), "ayse");
    await userEvent.type(screen.getByTestId("register-email"), "ayse@example.com");
    await userEvent.type(screen.getByTestId("register-password"), "Gu7lu-ve-uzun-parola");
    await userEvent.type(screen.getByTestId("register-password-confirm"), "Gu7lu-ve-uzun-parola");
    queue(json({ status: "verification_pending", email_delivery: "configured" }, 202));
    await userEvent.click(screen.getByTestId("register-submit"));

    await screen.findByTestId("verify-arrival-notice");
    const sent = JSON.parse(String(lastCall(fetchMock, "/auth/register")[1].body));
    expect(sent).not.toHaveProperty("role");
    expect(sent.requested_role).toBe("analyst");
  });

  it("e-posta gönderimi yapılandırılmamışsa 'gönderildi' demez", async () => {
    queue(json({ registration_enabled: true, email_delivery: "not_configured" }));
    renderAt("/register");
    expect(await screen.findByTestId("register-no-delivery")).toBeInTheDocument();

    await userEvent.type(screen.getByTestId("register-username"), "ayse");
    await userEvent.type(screen.getByTestId("register-email"), "ayse@example.com");
    await userEvent.type(screen.getByTestId("register-password"), "Gu7lu-ve-uzun-parola");
    await userEvent.type(screen.getByTestId("register-password-confirm"), "Gu7lu-ve-uzun-parola");
    queue(json({ status: "verification_pending", email_delivery: "not_configured" }, 202));
    await userEvent.click(screen.getByTestId("register-submit"));

    const notice = await screen.findByTestId("verify-arrival-notice");
    expect(notice).toHaveTextContent(/gönderilmedi/);
    expect(notice).not.toHaveTextContent(/gelen 8 haneli/);
  });

  it("username-taken hatasını kullanıcı adı alanında gösterir", async () => {
    queue(json({ registration_enabled: true, email_delivery: "configured" }));
    renderAt("/register");
    await screen.findByTestId("register-submit");
    await userEvent.type(screen.getByTestId("register-username"), "ayse");
    await userEvent.type(screen.getByTestId("register-email"), "ayse@example.com");
    await userEvent.type(screen.getByTestId("register-password"), "Gu7lu-ve-uzun-parola");
    await userEvent.type(screen.getByTestId("register-password-confirm"), "Gu7lu-ve-uzun-parola");
    queue(problem("username-taken", 409));
    await userEvent.click(screen.getByTestId("register-submit"));

    expect(await screen.findByText(/kullanıcı adı kullanılamıyor/i)).toBeInTheDocument();
    expect(screen.getByTestId("register-username")).toHaveAttribute("aria-invalid", "true");
  });

  it("form açıkken kayıt kapatılırsa form yerine açıklama gösterir", async () => {
    queue(json({ registration_enabled: true, email_delivery: "configured" }));
    renderAt("/register");
    await screen.findByTestId("register-submit");
    await userEvent.type(screen.getByTestId("register-username"), "ayse");
    await userEvent.type(screen.getByTestId("register-email"), "ayse@example.com");
    await userEvent.type(screen.getByTestId("register-password"), "Gu7lu-ve-uzun-parola");
    await userEvent.type(screen.getByTestId("register-password-confirm"), "Gu7lu-ve-uzun-parola");
    queue(problem("registration-closed", 403));
    await userEvent.click(screen.getByTestId("register-submit"));

    expect(await screen.findByTestId("register-closed")).toHaveTextContent(/kaydı şu anda kapalı/);
    expect(screen.queryByTestId("register-submit")).not.toBeInTheDocument();
  });

  it("geçersiz form backend'e istek göndermez", async () => {
    queue(json({ registration_enabled: true, email_delivery: "configured" }));
    renderAt("/register");
    await screen.findByTestId("register-submit");
    await userEvent.click(screen.getByTestId("register-submit"));
    expect(screen.getByText("Kullanıcı adı gerekli.")).toBeInTheDocument();
    expect(accountCalls()).toHaveLength(1);
  });
});

describe("VerifyEmailPage", () => {
  async function fill(email: string, code: string) {
    await userEvent.type(screen.getByTestId("verify-email"), email);
    await userEvent.type(screen.getByTestId("verify-code"), code);
  }

  it("doğru kodla doğrulama yapar ve giriş ekranına bağlantı verir", async () => {
    renderAt("/verify-email");
    await fill("ayse@example.com", "12345678");
    queue(json({ email_verified: true }));
    await userEvent.click(screen.getByTestId("verify-submit"));

    expect(await screen.findByTestId("verify-success")).toBeInTheDocument();
    const [, init] = lastCall(fetchMock, "/auth/verify-email");
    expect(JSON.parse(String(init.body))).toEqual({ email: "ayse@example.com", code: "12345678" });
  });

  it("invalid-code yanıtında başarı göstermez", async () => {
    renderAt("/verify-email");
    await fill("ayse@example.com", "00000000");
    queue(problem("invalid-code", 400));
    await userEvent.click(screen.getByTestId("verify-submit"));

    expect(await screen.findByTestId("verify-error")).toHaveTextContent(/Kod geçersiz/);
    expect(screen.queryByTestId("verify-success")).not.toBeInTheDocument();
  });

  it("uç nokta yoksa (404) gerçek hatayı gösterir, sahte başarı yok", async () => {
    renderAt("/verify-email");
    await fill("ayse@example.com", "12345678");
    queue(json({ detail: "Not Found" }, 404));
    await userEvent.click(screen.getByTestId("verify-submit"));

    expect(await screen.findByTestId("verify-error")).toHaveTextContent(/etkin değil/);
    expect(screen.queryByTestId("verify-success")).not.toBeInTheDocument();
  });

  it("kod alanı yalnızca 8 rakam kabul eder", async () => {
    renderAt("/verify-email");
    await userEvent.type(screen.getByTestId("verify-code"), "12ab3456789");
    expect(screen.getByTestId("verify-code")).toHaveValue("12345678");
  });

  it("yeniden gönderme hesabın varlığını ima etmeyen genel mesaj gösterir", async () => {
    renderAt("/verify-email");
    await userEvent.type(screen.getByTestId("verify-email"), "kimse@example.com");
    queue(json({ status: "accepted", email_delivery: "configured" }, 202));
    await userEvent.click(screen.getByTestId("verify-resend"));

    const result = await screen.findByTestId("verify-resend-result");
    expect(result).toHaveTextContent(/hesap varsa/);
    expect(JSON.parse(String(lastCall(fetchMock, "/auth/resend-verification")[1].body))).toEqual({
      email: "kimse@example.com",
    });
  });
});

describe("parola sıfırlama", () => {
  it("istek sonrası genel mesajla kod ekranına geçer ve sıfırlamayı tamamlar", async () => {
    renderAt("/forgot-password");
    await userEvent.type(screen.getByTestId("forgot-email"), "ayse@example.com");
    queue(json({ status: "accepted", email_delivery: "configured" }, 202));
    await userEvent.click(screen.getByTestId("forgot-submit"));

    expect(await screen.findByTestId("reset-arrival-notice")).toHaveTextContent(/hesap varsa/);
    expect(screen.getByTestId("reset-email")).toHaveValue("ayse@example.com");

    await userEvent.type(screen.getByTestId("reset-code"), "87654321");
    await userEvent.type(screen.getByTestId("reset-password"), "Yeni-guclu-parola-9");
    await userEvent.type(screen.getByTestId("reset-password-confirm"), "Yeni-guclu-parola-9");
    queue(json({ password_reset: true }));
    await userEvent.click(screen.getByTestId("reset-submit"));

    expect(await screen.findByTestId("reset-success")).toBeInTheDocument();
    expect(JSON.parse(String(lastCall(fetchMock, "/auth/reset-password")[1].body))).toEqual({
      email: "ayse@example.com",
      code: "87654321",
      new_password: "Yeni-guclu-parola-9",
    });
  });

  it("422 alan hatalarını gösterir ve başarı göstermez", async () => {
    renderAt("/reset-password");
    await userEvent.type(screen.getByTestId("reset-email"), "ayse@example.com");
    await userEvent.type(screen.getByTestId("reset-code"), "87654321");
    await userEvent.type(screen.getByTestId("reset-password"), "Yeni-guclu-parola-9");
    await userEvent.type(screen.getByTestId("reset-password-confirm"), "Yeni-guclu-parola-9");
    queue(
      problem("request-validation", 422, "x", {
        errors: [{ loc: ["body", "new_password"], msg: "parola çok yaygın", type: "value_error" }],
      }),
    );
    await userEvent.click(screen.getByTestId("reset-submit"));

    const alert = await screen.findByTestId("reset-error");
    expect(alert).toHaveTextContent("Yeni parola: parola çok yaygın");
    expect(screen.queryByTestId("reset-success")).not.toBeInTheDocument();
  });

  it("e-posta gönderimi yapılandırılmamışsa 'gönderildi' demez", async () => {
    renderAt("/forgot-password");
    await userEvent.type(screen.getByTestId("forgot-email"), "ayse@example.com");
    queue(json({ status: "accepted", email_delivery: "not_configured" }, 202));
    await userEvent.click(screen.getByTestId("forgot-submit"));
    expect(await screen.findByTestId("reset-arrival-notice")).toHaveTextContent(/gönderilmedi/);
  });
});

describe("LoginPage — doğrulanmamış e-posta", () => {
  it("403 email-not-verified yanıtında oturum açmaz ve doğrulama ekranına yönlendirir", async () => {
    renderAt("/login");
    await userEvent.type(screen.getByTestId("login-username"), "ayse@example.com");
    await userEvent.type(screen.getByTestId("login-password"), "Gu7lu-ve-uzun-parola");
    queue(problem("email-not-verified", 403, "E-posta doğrulanmadı."));
    await userEvent.click(screen.getByTestId("login-submit"));

    expect(await screen.findByRole("alert")).toHaveTextContent(/henüz doğrulanmadı/);
    await userEvent.click(screen.getByTestId("login-verify-link"));
    await waitFor(() => expect(screen.getByTestId("verify-email")).toHaveValue("ayse@example.com"));
    expect(screen.getByTestId("verify-arrival-notice")).toHaveTextContent(/önce e-posta adresinizi doğrulamanız/);
  });

  it("kayıt ve parola sıfırlama bağlantılarını gösterir", () => {
    renderAt("/login");
    expect(screen.getByRole("link", { name: "Hesap oluşturun" })).toHaveAttribute("href", "/register");
    expect(screen.getByRole("link", { name: "Parolamı unuttum" })).toHaveAttribute("href", "/forgot-password");
  });
});


describe("doğrulama kodu biçimi", () => {
  it("8 haneli kodu kabul eder, 6 haneli eski biçimi reddeder", async () => {
    const { validateCode } = await import("@/auth/accountValidation");
    expect(validateCode("12345678")).toBeNull();
    expect(validateCode("123456")).toMatch(/8 haneli/);
    expect(validateCode("1234567a")).toMatch(/8 haneli/);
  });
});
