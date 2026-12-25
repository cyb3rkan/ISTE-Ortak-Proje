/**
 * Parola sıfırlama — `POST /auth/reset-password`.
 *
 *  - E-posta + 8 haneli kod + yeni parola. Kod 15 dakika geçerlidir.
 *  - Başarıda backend hesabın tüm oturumlarını geçersiz kılar. Bu sekmede
 *    açık bir oturum varsa yerel durum da temizlenir; kullanıcı yeni
 *    parolasıyla tekrar giriş yapar.
 *  - Parolalar yalnızca component state içinde tutulur, loglanmaz.
 */

import { useState } from "react";
import type { FormEvent } from "react";
import { Link, useLocation } from "react-router";

import { AccountApiError, describeAccountError, resetPassword } from "@/auth/accountApi";
import type { FieldError } from "@/auth/accountApi";
import {
  CODE_LENGTH,
  EMAIL_MAX_LENGTH,
  PASSWORD_MAX_LENGTH,
  validateCode,
  validateEmail,
  validatePassword,
  validatePasswordConfirmation,
} from "@/auth/accountValidation";
import { useAuth } from "@/auth/useAuth";
import {
  AuthCard,
  FieldErrorList,
  FormAlert,
  PasswordRequirementList,
  SubmitButton,
  TextField,
} from "@/components/auth/AuthFormParts";

export interface ResetPasswordLocationState {
  email?: string;
  notice?: "requested" | "requested-no-delivery";
}

function readState(state: unknown): ResetPasswordLocationState {
  if (!state || typeof state !== "object") return {};
  const rec = state as Record<string, unknown>;
  return {
    email: typeof rec.email === "string" ? rec.email.slice(0, EMAIL_MAX_LENGTH) : undefined,
    notice:
      rec.notice === "requested" || rec.notice === "requested-no-delivery"
        ? rec.notice
        : undefined,
  };
}

const FIELD_LABELS = {
  email: "E-posta",
  code: "Kod",
  new_password: "Yeni parola",
} as const;

type FieldErrors = Partial<Record<"email" | "code" | "password" | "confirm", string>>;

export function ResetPasswordPage() {
  const location = useLocation();
  const { status: authStatus, logout } = useAuth();
  const [arrival] = useState(() => readState(location.state));

  const [email, setEmail] = useState(arrival.email ?? "");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [serverFieldErrors, setServerFieldErrors] = useState<readonly FieldError[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [done, setDone] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setFormError(null);
    setServerFieldErrors([]);

    const errors: FieldErrors = {};
    const eErr = validateEmail(email);
    if (eErr) errors.email = eErr;
    const cErr = validateCode(code);
    if (cErr) errors.code = cErr;
    const pErr = validatePassword(password, { email });
    if (pErr) errors.password = pErr;
    const confirmErr = validatePasswordConfirmation(password, confirm);
    if (confirmErr) errors.confirm = confirmErr;
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setSubmitting(true);
    try {
      await resetPassword({ email: email.trim(), code: code.trim(), new_password: password });
      setPassword("");
      setConfirm("");
      setDone(true);
      // Backend tüm oturumları düşürdü; bu sekmedeki bellek içi oturumu da temizle.
      if (authStatus === "authenticated") await logout();
    } catch (err) {
      setFormError(describeAccountError(err));
      if (err instanceof AccountApiError) setServerFieldErrors(err.fieldErrors);
    } finally {
      setSubmitting(false);
    }
  }

  if (done) {
    return (
      <AuthCard title="IOC Enricher — Parola Güncellendi">
        <FormAlert tone="success" testId="reset-success">
          Parolanız sıfırlandı. Güvenliğiniz için hesabınızdaki tüm açık oturumlar kapatıldı;
          yeni parolanızla giriş yapın.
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
      title="IOC Enricher — Parolayı Sıfırla"
      description="E-postanıza gönderilen 8 haneli kodu ve yeni parolanızı girin. Kod 15 dakika geçerlidir."
      footer={
        <>
          <p>
            Kodunuz yok mu?{" "}
            <Link to="/forgot-password" className="text-accent hover:underline">
              Yeni sıfırlama kodu isteyin
            </Link>
          </p>
          <p>
            <Link to="/login" className="text-accent hover:underline">
              Giriş ekranına dön
            </Link>
          </p>
        </>
      }
    >
      {arrival.notice === "requested" ? (
        <FormAlert tone="info" testId="reset-arrival-notice">
          İsteğiniz alındı. Bu adrese kayıtlı bir hesap varsa parola sıfırlama kodu
          gönderilir.
        </FormAlert>
      ) : null}
      {arrival.notice === "requested-no-delivery" ? (
        <FormAlert tone="warning" testId="reset-arrival-notice">
          İsteğiniz alındı ancak sunucuda e-posta gönderimi yapılandırılmadığı için sıfırlama
          kodu gönderilmedi. Sistem yöneticinizle iletişime geçin.
        </FormAlert>
      ) : null}

      <form className="space-y-4" onSubmit={handleSubmit} noValidate aria-label="Parola sıfırlama formu">
        <TextField
          id="reset-email"
          label="E-posta"
          type="email"
          inputMode="email"
          value={email}
          onChange={setEmail}
          autoComplete="email"
          maxLength={EMAIL_MAX_LENGTH}
          error={fieldErrors.email}
        />
        <TextField
          id="reset-code"
          label="Sıfırlama kodu"
          inputMode="numeric"
          value={code}
          onChange={(v) => setCode(v.replace(/\D/g, "").slice(0, CODE_LENGTH))}
          autoComplete="one-time-code"
          maxLength={CODE_LENGTH}
          error={fieldErrors.code}
        />
        <TextField
          id="reset-password"
          label="Yeni parola"
          type="password"
          value={password}
          onChange={setPassword}
          autoComplete="new-password"
          maxLength={PASSWORD_MAX_LENGTH}
          error={fieldErrors.password}
          describedBy="reset-password-requirements"
        />
        <PasswordRequirementList
          id="reset-password-requirements"
          password={password}
          context={{ email }}
        />
        <TextField
          id="reset-password-confirm"
          label="Yeni parola (tekrar)"
          type="password"
          value={confirm}
          onChange={setConfirm}
          autoComplete="new-password"
          maxLength={PASSWORD_MAX_LENGTH}
          error={fieldErrors.confirm}
        />

        {formError ? (
          <FormAlert tone="error" testId="reset-error">
            {formError}
            <FieldErrorList errors={serverFieldErrors} labels={FIELD_LABELS} />
          </FormAlert>
        ) : null}

        <SubmitButton
          busy={submitting}
          label="Parolayı Sıfırla"
          busyLabel="Sıfırlanıyor…"
          testId="reset-submit"
        />
      </form>
    </AuthCard>
  );
}
