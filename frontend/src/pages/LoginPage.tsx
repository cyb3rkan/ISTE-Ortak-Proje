/**
 * Giriş sayfası.
 *
 * Güvenlik notları:
 *  - Password alanı `autoComplete="current-password"` ve `type="password"`
 *    kullanır; değer yalnızca component state içinde tutulur ve hiçbir zaman loglanmaz.
 *  - Başarılı giriş sonrası access token, AuthProvider tarafından memory içinde tutulur;
 *    web storage içine hiçbir şey yazılmaz.
 *  - Hatalar genel şekilde gösterilir — backend zaten bilgi sızdırmayan
 *    "Geçersiz kullanıcı adı veya parola." mesajı döndürür.
 *  - `username` alanı kullanıcı adı VEYA e-posta kabul eder
 *    (docs/tr/security/accounts-api-contract.md). Parola doğru ama e-posta
 *    doğrulanmamışsa backend `403 email-not-verified` döner; kullanıcı
 *    doğrulama ekranına yönlendirilir.
 *  - İki aşamalı doğrulamalı hesapta parola adımı oturum açmaz: backend kısa
 *    ömürlü bir `mfa_token` döner (yalnızca bellekte tutulur), parola state'ten
 *    silinir ve uygulama kodu (veya kurtarma kodu) istenir.
 */

import { useState } from "react";
import type { FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router";

import { useAuth } from "@/auth/useAuth";
import { AuthApiError, MfaChallenge } from "@/auth/authApi";
import { safeRedirectPath } from "@/auth/safeRedirect";
import type { VerifyEmailLocationState } from "./VerifyEmailPage";

interface LocationState {
  from?: string;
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

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    setUnverified(false);
    setSubmitting(true);
    try {
      await login({ username, password });
      navigate(from, { replace: true });
    } catch (err) {
      if (err instanceof MfaChallenge) {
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
        <section className="w-full max-w-sm rounded-lg border border-surface-border bg-surface-raised">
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
              className="w-full rounded-md bg-accent px-4 py-2 text-sm font-semibold text-slate-900 transition hover:bg-accent/90 disabled:cursor-not-allowed disabled:opacity-60"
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
      <section className="w-full max-w-sm rounded-lg border border-surface-border bg-surface-raised">
        <header className="border-b border-surface-border px-5 py-4">
          <div className="flex items-center gap-2">
            <span className="text-accent text-lg font-bold">◆</span>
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
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              data-testid="login-username"
              className="mt-1 w-full rounded-md border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-accent focus:outline-hidden"
            />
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
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              data-testid="login-password"
              className="mt-1 w-full rounded-md border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-accent focus:outline-hidden"
            />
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
            className="w-full rounded-md bg-accent px-4 py-2 text-sm font-semibold text-slate-900 transition hover:bg-accent/90 disabled:cursor-not-allowed disabled:opacity-60"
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