/**
 * Giriş sayfası.
 *
 * Güvenlik notları:
 *  - Password alanı `autoComplete="current-password"` ve `type="password"`
 *    kullanır; değer yalnızca component state içinde tutulur ve hiçbir zaman loglanmaz.
 *  - Başarılı giriş sonrası access token, AuthProvider tarafından memory içinde tutulur;
 *    web storage içine hiçbir şey yazılmaz.
 *  - Hata metnini authApi seçer: yanlış parola ile olmayan hesap aynı metni
 *    alır; sunucuya ulaşılamaması parola hatası gibi gösterilmez.
 *  - `username` alanı kullanıcı adı VEYA e-posta kabul eder
 *    (docs/tr/security/accounts-api-contract.md). Parola doğru ama e-posta
 *    doğrulanmamışsa backend `403 email-not-verified` döner; kullanıcı
 *    doğrulama ekranına yönlendirilir.
 *  - İki aşamalı doğrulamalı hesapta parola adımı oturum açmaz: backend kısa
 *    ömürlü bir `mfa_token` döner (yalnızca bellekte tutulur), parola state'ten
 *    silinir ve uygulama kodu (veya kurtarma kodu) istenir.
 */

import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router";

import { useAuth } from "@/auth/useAuth";
import { AuthApiError, MfaChallenge } from "@/auth/authApi";
import { safeRedirectPath } from "@/auth/safeRedirect";
import type { VerifyEmailLocationState } from "./VerifyEmailPage";

interface LocationState {
  from?: string;
}

type LoginField = "username" | "password";
type LoginFieldErrors = Partial<Record<LoginField, string>>;

const FIELD_ORDER: readonly LoginField[] = ["username", "password"];

const EMPTY_MESSAGE: Record<LoginField, string> = {
  username: "Kullanıcı adınızı veya e-posta adresinizi girin.",
  password: "Parolanızı girin.",
};

// The backend's 422 text is English and generic; the only server-side rule
// the client does not check is the length limit.
const SERVER_MESSAGE: Record<LoginField, string> = {
  username: "Kullanıcı adı veya e-posta geçersiz (en fazla 256 karakter).",
  password: "Parola geçersiz (en fazla 256 karakter).",
};

function validateLogin(username: string, password: string): LoginFieldErrors {
  const errors: LoginFieldErrors = {};
  if (!username.trim()) errors.username = EMPTY_MESSAGE.username;
  if (!password) errors.password = EMPTY_MESSAGE.password;
  return errors;
}

function isLoginField(field: string): field is LoginField {
  return field === "username" || field === "password";
}

export function LoginPage() {
  const { status, login, completeMfaLogin } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  // Yalnızca uygulama içi path'lere dönülür (open-redirect koruması).
  const from = safeRedirectPath((location.state as LocationState | null)?.from);

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<LoginFieldErrors>({});
  const usernameRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  // Focus moves after the render that marks the field invalid, so assistive
  // technology announces the field together with its error.
  const [focusRequest, setFocusRequest] = useState<{ field: LoginField } | null>(null);
  useEffect(() => {
    if (!focusRequest) return;
    const ref = focusRequest.field === "username" ? usernameRef : passwordRef;
    ref.current?.focus();
  }, [focusRequest]);
  const [unverified, setUnverified] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  // Second step of a two-factor sign-in (memory only, never stored).
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);

  // Zaten giriş yapılmışsa doğrudan yönlendir.
  if (status === "authenticated") {
    return <Navigate to={from} replace />;
  }

  // E-postayla giriş denendiyse doğrulama ekranında önceden doldurulur
  // (yalnızca router state; URL'ye yazılmaz).
  const verifyState: VerifyEmailLocationState = {
    email: username.includes("@") ? username.trim() : undefined,
    notice: "login-unverified",
  };

  /** Request focus on the first invalid field; true when there is one. */
  function showFieldErrors(errors: LoginFieldErrors): boolean {
    const first = FIELD_ORDER.find((field) => errors[field]);
    if (!first) return false;
    setFocusRequest({ field: first });
    return true;
  }

  /** A server 422 naming a login field, as field errors; otherwise null. */
  function loginFieldErrors(err: unknown): LoginFieldErrors | null {
    if (!(err instanceof AuthApiError) || err.status !== 422) return null;
    const errors: LoginFieldErrors = {};
    for (const { field } of err.fieldErrors) {
      if (isLoginField(field)) errors[field] = SERVER_MESSAGE[field];
    }
    return Object.keys(errors).length > 0 ? errors : null;
  }

  function clearFieldError(field: LoginField) {
    setFieldErrors((current) => {
      if (!current[field]) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    setUnverified(false);
    // An incomplete form is never sent (it would only spend a login attempt).
    const errors = validateLogin(username, password);
    setFieldErrors(errors);
    if (showFieldErrors(errors)) return;
    setSubmitting(true);
    try {
      await login({ username, password });
      navigate(from, { replace: true });
    } catch (err) {
      const serverErrors = loginFieldErrors(err);
      if (serverErrors) {
        setFieldErrors(serverErrors);
        showFieldErrors(serverErrors);
      } else if (err instanceof MfaChallenge) {
        setMfaToken(err.mfaToken);
        setPassword("");
      } else if (err instanceof AuthApiError && err.code === "email-not-verified") {
        setUnverified(true);
        setError(
          "E-posta adresiniz henüz doğrulanmadı. Giriş yapmadan önce e-postanızı doğrulayın.",
        );
      } else if (err instanceof AuthApiError) {
        setError(err.message);
      } else {
        setError("Giriş başarısız oldu. Lütfen tekrar deneyin.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  function restart() {
    setMfaToken(null);
    setMfaCode("");
    setUseRecovery(false);
    setPassword("");
    setError(null);
  }

  async function handleMfaSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting || !mfaToken || !completeMfaLogin) return;
    const code = mfaCode.trim();
    if (useRecovery ? !code : !/^[0-9]{6}$/.test(code)) {
      setError(useRecovery ? "Kurtarma kodunu girin." : "Uygulamadaki 6 haneli kodu girin.");
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      await completeMfaLogin(mfaToken, useRecovery ? { recovery_code: code } : { code });
      navigate(from, { replace: true });
    } catch (err) {
      setMfaCode("");
      setError(
        err instanceof AuthApiError ? err.message : "Doğrulama başarısız oldu. Lütfen tekrar deneyin.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  if (mfaToken) {
    return (
      <div className="flex min-h-[70vh] items-center justify-center">
        <section className="glass-strong w-full max-w-sm">
          <header className="border-b border-surface-border px-5 py-4">
            <h1 className="text-sm font-semibold text-slate-100">İki aşamalı doğrulama</h1>
          </header>
          <form className="space-y-4 p-5" onSubmit={(e) => void handleMfaSubmit(e)} noValidate>
            <p className="text-xs text-slate-400">
              {useRecovery
                ? "Kaydettiğiniz kurtarma kodlarından birini girin (her biri bir kez kullanılır)."
                : "Kimlik doğrulayıcı uygulamanızdaki 6 haneli kodu girin."}
            </p>
            <div>
              <label
                htmlFor={useRecovery ? "mfa-recovery" : "mfa-code"}
                className="text-xs font-medium text-slate-400"
              >
                {useRecovery ? "Kurtarma kodu" : "Doğrulama kodu"}
              </label>
              <input
                key={useRecovery ? "recovery" : "code"}
                id={useRecovery ? "mfa-recovery" : "mfa-code"}
                data-testid={useRecovery ? "mfa-recovery" : "mfa-code"}
                name="code"
                inputMode={useRecovery ? "text" : "numeric"}
                autoComplete="one-time-code"
                autoFocus
                maxLength={useRecovery ? 64 : 6}
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="mt-1 w-full rounded-md border border-surface-border bg-surface px-3 py-2 font-mono text-sm tracking-widest text-slate-100 focus:border-accent focus:outline-hidden"
              />
            </div>
            {error ? (
              <p
                role="alert"
                className="rounded-md border border-risk-critical/40 bg-risk-critical/10 px-3 py-2 text-xs text-risk-critical"
              >
                {error}
              </p>
            ) : null}
            <button
              type="submit"
              disabled={submitting}
              data-testid="mfa-submit"
              className="w-full rounded-xl px-4 py-2 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-60 bg-[linear-gradient(135deg,#6366f1,#4f46e5)] text-white shadow-[0_6px_20px_rgb(79_70_229/0.3)] hover:brightness-110"
            >
              {submitting ? "Doğrulanıyor…" : "Doğrula"}
            </button>
            <div className="flex justify-between text-xs">
              <button
                type="button"
                data-testid="mfa-use-recovery"
                onClick={() => { setUseRecovery((v) => !v); setMfaCode(""); setError(null); }}
                className="text-accent hover:underline"
              >
                {useRecovery ? "Uygulama kodu kullan" : "Kurtarma kodu kullan"}
              </button>
              <button
                type="button"
                data-testid="mfa-restart"
                onClick={restart}
                className="text-slate-400 hover:underline"
              >
                Baştan başla
              </button>
            </div>
          </form>
        </section>
      </div>
    );
  }

  return (
    <div className="flex min-h-[70vh] items-center justify-center">
      <section className="glass-strong w-full max-w-sm">
        <header className="border-b border-surface-border px-5 py-4">
          <div className="flex items-center gap-2">
            <span className="rail-logo" aria-hidden="true" />
            <h1 className="text-sm font-semibold text-slate-100">
              IOC Enricher — Giriş Yap
            </h1>
          </div>
        </header>
        <form className="space-y-4 p-5" onSubmit={handleSubmit} noValidate>
          <div>
            <label
              htmlFor="login-username"
              className="text-xs font-medium text-slate-400"
            >
              Kullanıcı Adı veya E-posta
            </label>
            <input
              id="login-username"
              name="username"
              type="text"
              autoComplete="username"
              required
              ref={usernameRef}
              value={username}
              onChange={(e) => {
                setUsername(e.target.value);
                clearFieldError("username");
              }}
              aria-invalid={fieldErrors.username ? true : undefined}
              aria-describedby={fieldErrors.username ? "login-username-error" : undefined}
              data-testid="login-username"
              className={`mt-1 w-full rounded-md border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-accent focus:outline-hidden ${
                fieldErrors.username ? "border-risk-critical/60" : "border-surface-border"
              }`}
            />
            {fieldErrors.username ? (
              <p id="login-username-error" className="mt-1 text-xs text-risk-critical">
                {fieldErrors.username}
              </p>
            ) : null}
          </div>
          <div>
            <label
              htmlFor="login-password"
              className="text-xs font-medium text-slate-400"
            >
              Parola
            </label>
            <input
              id="login-password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
              ref={passwordRef}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                clearFieldError("password");
              }}
              aria-invalid={fieldErrors.password ? true : undefined}
              aria-describedby={fieldErrors.password ? "login-password-error" : undefined}
              data-testid="login-password"
              className={`mt-1 w-full rounded-md border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-accent focus:outline-hidden ${
                fieldErrors.password ? "border-risk-critical/60" : "border-surface-border"
              }`}
            />
            {fieldErrors.password ? (
              <p id="login-password-error" className="mt-1 text-xs text-risk-critical">
                {fieldErrors.password}
              </p>
            ) : null}
          </div>

          {error ? (
            <p
              role="alert"
              className="rounded-md border border-risk-critical/40 bg-risk-critical/10 px-3 py-2 text-xs text-risk-critical"
            >
              {error}
              {unverified ? (
                <>
                  {" "}
                  <Link
                    to="/verify-email"
                    state={verifyState}
                    className="font-medium underline"
                    data-testid="login-verify-link"
                  >
                    E-postamı doğrula
                  </Link>
                </>
              ) : null}
            </p>
          ) : null}

          <button
            type="submit"
            disabled={submitting}
            data-testid="login-submit"
            className="w-full rounded-xl px-4 py-2 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-60 bg-[linear-gradient(135deg,#6366f1,#4f46e5)] text-white shadow-[0_6px_20px_rgb(79_70_229/0.3)] hover:brightness-110"
          >
            {submitting ? "Giriş yapılıyor…" : "Giriş Yap"}
          </button>
        </form>
        <footer className="space-y-1 border-t border-surface-border px-5 py-3 text-xs text-slate-400">
          <p>
            <Link to="/forgot-password" className="text-accent hover:underline">
              Parolamı unuttum
            </Link>
          </p>
          <p>
            Hesabınız yok mu?{" "}
            <Link to="/register" className="text-accent hover:underline">
              Hesap oluşturun
            </Link>
          </p>
          <p>
            Kodunuz mu var?{" "}
            <Link to="/verify-email" className="text-accent hover:underline">
              E-postanızı doğrulayın
            </Link>
          </p>
        </footer>
      </section>
    </div>
  );
}