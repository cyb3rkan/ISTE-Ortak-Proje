/**
 * E-posta doğrulama — `POST /auth/verify-email` + `POST /auth/resend-verification`.
 *
 *  - Doğrulama, e-postayla gönderilen 8 haneli kodla yapılır (bağlantı/token yok).
 *  - Kayıt veya giriş ekranından gelinirse e-posta router state ile önceden
 *    doldurulur; URL'ye veya web storage'a yazılmaz.
 *  - Yeniden gönderme yanıtı hesap var/yok fark etmeksizin aynıdır; arayüz de
 *    hesabın varlığını ima etmeyen genel bir mesaj gösterir. Sunucuda e-posta
 *    gönderimi yapılandırılmamışsa "gönderildi" denmez.
 *  - Başarılı doğrulama oturum açmaz; kullanıcı giriş ekranına yönlendirilir.
 */

import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link, useLocation } from "react-router";

import { describeAccountError, resendVerification, verifyEmail } from "@/auth/accountApi";
import {
  CODE_LENGTH,
  EMAIL_MAX_LENGTH,
  validateCode,
  validateEmail,
} from "@/auth/accountValidation";
import type { EmailDelivery } from "@/auth/authTypes";
import { useCountdown } from "@/hooks/useCountdown";
import {
  AuthCard,
  FormAlert,
  SubmitButton,
  TextField,
} from "@/components/auth/AuthFormParts";

export interface VerifyEmailLocationState {
  email?: string;
  notice?: "registered" | "registered-no-delivery" | "login-unverified";
}

function readState(state: unknown): VerifyEmailLocationState {
  if (!state || typeof state !== "object") return {};
  const rec = state as Record<string, unknown>;
  const notice = rec.notice;
  return {
    email: typeof rec.email === "string" ? rec.email.slice(0, EMAIL_MAX_LENGTH) : undefined,
    notice:
      notice === "registered" ||
      notice === "registered-no-delivery" ||
      notice === "login-unverified"
        ? notice
        : undefined,
  };
}

function ArrivalNotice({ notice, email }: { notice: VerifyEmailLocationState["notice"]; email: string }) {
  if (notice === "registered") {
    return (
      <FormAlert tone="info" testId="verify-arrival-notice">
        Kayıt isteğiniz alındı. {email ? <strong>{email}</strong> : "E-posta"} adresine gelen 8
        haneli doğrulama kodunu girin. Kod birkaç dakika içinde gelmezse yeniden
        isteyebilirsiniz.
      </FormAlert>
    );
  }
  if (notice === "registered-no-delivery") {
    return (
      <FormAlert tone="warning" testId="verify-arrival-notice">
        Kayıt isteğiniz alındı ancak sunucuda e-posta gönderimi yapılandırılmadığı için
        doğrulama kodu gönderilmedi. E-posta doğrulanmadan giriş yapılamaz; sistem
        yöneticinizle iletişime geçin.
      </FormAlert>
    );
  }
  if (notice === "login-unverified") {
    return (
      <FormAlert tone="info" testId="verify-arrival-notice">
        Giriş yapabilmek için önce e-posta adresinizi doğrulamanız gerekiyor. Kodunuz yoksa
        aşağıdan yeni bir kod isteyin.
      </FormAlert>
    );
  }
  return null;
}

/** Backend: no new code for the same purpose within 60 s (CODE_RESEND_COOLDOWN_SECONDS). */
const RESEND_COOLDOWN_SECONDS = 60;
const RESEND_WAIT_ANNOUNCEMENT = `Yeni kodu ${RESEND_COOLDOWN_SECONDS} saniye sonra isteyebilirsiniz.`;
const RESEND_READY_ANNOUNCEMENT = "Artık yeni kod isteyebilirsiniz.";

function resendMessage(delivery: EmailDelivery): string {
  return delivery === "configured"
    ? "İsteğiniz alındı. Bu adrese ait doğrulama bekleyen bir hesap varsa yeni bir kod gönderilir. Önceki kodlar geçersiz olur; 60 saniye içinde tekrar istenirse yeni kod üretilmez."
    : "İsteğiniz alındı ancak sunucuda e-posta gönderimi yapılandırılmadığı için kod gönderilmedi.";
}

export function VerifyEmailPage() {
  const location = useLocation();
  const [arrival] = useState(() => readState(location.state));

  const [email, setEmail] = useState(arrival.email ?? "");
  const [code, setCode] = useState("");
  const [emailError, setEmailError] = useState<string | null>(null);
  const [codeError, setCodeError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verified, setVerified] = useState(false);

  const [resending, setResending] = useState(false);
  const [resendResult, setResendResult] = useState<{ tone: "info" | "warning" | "error"; message: string } | null>(null);
  // A code was just sent (registration or a resend): the backend issues no
  // new one for 60 s, so the button waits. Announced only at start and end.
  const justSent = arrival.notice === "registered";
  const cooldown = useCountdown(justSent ? RESEND_COOLDOWN_SECONDS : 0);
  const [resendAnnouncement, setResendAnnouncement] = useState(justSent ? RESEND_WAIT_ANNOUNCEMENT : "");
  const wasCounting = useRef(justSent);

  useEffect(() => {
    if (cooldown.remaining > 0) {
      wasCounting.current = true;
    } else if (wasCounting.current) {
      wasCounting.current = false;
      setResendAnnouncement(RESEND_READY_ANNOUNCEMENT);
    }
  }, [cooldown.remaining]);

  async function handleVerify(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (verifying) return;
    setFormError(null);
    const eErr = validateEmail(email);
    const cErr = validateCode(code);
    setEmailError(eErr);
    setCodeError(cErr);
    if (eErr || cErr) return;

    setVerifying(true);
    try {
      await verifyEmail({ email: email.trim(), code: code.trim() });
      setVerified(true);
    } catch (err) {
      setFormError(describeAccountError(err));
    } finally {
      setVerifying(false);
    }
  }

  async function handleResend() {
    if (resending) return;
    setResendResult(null);
    const eErr = validateEmail(email);
    setEmailError(eErr);
    if (eErr) return;

    setResending(true);
    try {
      const result = await resendVerification(email.trim());
      setResendResult({
        tone: result.email_delivery === "configured" ? "info" : "warning",
        message: resendMessage(result.email_delivery),
      });
      cooldown.start(RESEND_COOLDOWN_SECONDS);
      setResendAnnouncement(RESEND_WAIT_ANNOUNCEMENT);
    } catch (err) {
      setResendResult({ tone: "error", message: describeAccountError(err) });
    } finally {
      setResending(false);
    }
  }

  if (verified) {
    return (
      <AuthCard title="IOC Enricher — E-posta Doğrulandı">
        <FormAlert tone="success" testId="verify-success">
          E-posta adresiniz doğrulandı. Artık hesabınızla giriş yapabilirsiniz.
        </FormAlert>
        <Link
          to="/login"
          className="block w-full rounded-xl px-4 py-2 text-center text-sm font-semibold bg-[linear-gradient(135deg,#6366f1,#4f46e5)] text-white shadow-[0_6px_20px_rgb(79_70_229/0.3)] hover:brightness-110 transition"
        >
          Giriş ekranına git
        </Link>
      </AuthCard>
    );
  }

  return (
    <AuthCard
      title="IOC Enricher — E-posta Doğrulama"
      description="E-postanıza gönderilen 8 haneli kodu girin. Kod 30 dakika geçerlidir ve tek kullanımlıktır."
      footer={
        <>
          <p>
            <Link to="/login" className="text-accent hover:underline">
              Giriş ekranına dön
            </Link>
          </p>
          <p>
            Hesabınız yok mu?{" "}
            <Link to="/register" className="text-accent hover:underline">
              Hesap oluşturun
            </Link>
          </p>
        </>
      }
    >
      <ArrivalNotice notice={arrival.notice} email={arrival.email ?? ""} />

      <form className="space-y-4" onSubmit={handleVerify} noValidate aria-label="E-posta doğrulama formu">
        <TextField
          id="verify-email"
          label="E-posta"
          type="email"
          inputMode="email"
          value={email}
          onChange={setEmail}
          autoComplete="email"
          maxLength={EMAIL_MAX_LENGTH}
          error={emailError}
        />
        <TextField
          id="verify-code"
          label="Doğrulama kodu"
          inputMode="numeric"
          value={code}
          onChange={(v) => setCode(v.replace(/\D/g, "").slice(0, CODE_LENGTH))}
          autoComplete="one-time-code"
          maxLength={CODE_LENGTH}
          error={codeError}
        />

        {formError ? (
          <FormAlert tone="error" testId="verify-error">
            {formError}
          </FormAlert>
        ) : null}

        <SubmitButton
          busy={verifying}
          label="E-postamı Doğrula"
          busyLabel="Doğrulanıyor…"
          testId="verify-submit"
        />
      </form>

      <div className="space-y-2 border-t border-surface-border pt-4">
        <p className="text-xs text-slate-400">Kod gelmedi veya süresi mi doldu?</p>
        <button
          type="button"
          onClick={() => void handleResend()}
          disabled={resending || cooldown.remaining > 0}
          aria-busy={resending || undefined}
          data-testid="verify-resend"
          className="w-full rounded-md border border-surface-border bg-surface px-4 py-2 text-sm text-slate-200 hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {resending ? "Gönderiliyor…" : "Yeni kod gönder"}
        </button>
        {cooldown.remaining > 0 ? (
          <p className="text-xs text-slate-400" data-testid="verify-resend-wait">
            Yeni kodu {cooldown.remaining} sn sonra isteyebilirsiniz.
          </p>
        ) : null}
        <p className="sr-only" aria-live="polite" data-testid="verify-resend-live">
          {resendAnnouncement}
        </p>
        {resendResult ? (
          <FormAlert tone={resendResult.tone} testId="verify-resend-result">
            {resendResult.message}
          </FormAlert>
        ) : null}
      </div>
    </AuthCard>
  );
}
