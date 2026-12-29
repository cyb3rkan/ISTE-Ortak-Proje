/**
 * Kayıt sayfası — `GET /auth/registration` + `POST /auth/register`.
 *
 *  - Hesap türü seçimi: "Normal Kullanıcı" veya "SOC Ekip Üyesi". SOC seçimi
 *    yalnızca `requested_role: "analyst"` TALEBİ olarak gönderilir; backend
 *    hesabı her zaman `user` (Normal Kullanıcı) rolüyle açar ve SOC rolünü
 *    yalnızca bir yönetici onaylayınca verir. `role` alanı gönderilmez;
 *    Yönetici rolü hiçbir şekilde seçilemez.
 *  - Kayıt oturum açmaz. Başarıda kullanıcı e-posta doğrulama ekranına
 *    yönlendirilir; e-posta adresi yalnızca router state ile taşınır
 *    (URL'ye veya web storage'a yazılmaz).
 *  - E-posta zaten kayıtlıysa backend aynı 202 yanıtını döner; arayüz de
 *    hesabın oluşturulduğunu iddia etmeyen genel bir mesaj kullanır.
 *  - Parola yalnızca component state içinde tutulur, loglanmaz.
 */

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router";

import {
  AccountApiError,
  describeAccountError,
  fetchRegistrationStatus,
  registerAccount,
} from "@/auth/accountApi";
import type { FieldError } from "@/auth/accountApi";
import {
  EMAIL_MAX_LENGTH,
  PASSWORD_MAX_LENGTH,
  validateEmail,
  validatePassword,
  validatePasswordConfirmation,
  validateUsername,
} from "@/auth/accountValidation";
import type { RegistrationStatus, RequestedRole } from "@/auth/authTypes";
import { useAuth } from "@/auth/useAuth";
import {
  AuthCard,
  FieldErrorList,
  FormAlert,
  PasswordRequirementList,
  SubmitButton,
  TextField,
} from "@/components/auth/AuthFormParts";
import { LoadingState } from "@/components/common/LoadingState";
import type { VerifyEmailLocationState } from "./VerifyEmailPage";

const FIELD_LABELS = {
  username: "Kullanıcı adı",
  email: "E-posta",
  password: "Parola",
} as const;

type FieldErrors = Partial<Record<"username" | "email" | "password" | "confirm", string>>;

const ACCOUNT_TYPES: ReadonlyArray<{ value: RequestedRole; label: string; hint: string }> = [
  {
    value: "user",
    label: "Normal Kullanıcı",
    hint: "IOC analizi ve sade, anlaşılır raporlar.",
  },
  {
    value: "analyst",
    label: "SOC Ekip Üyesi",
    hint: "Teknik SOC raporları. Hesabınız Normal Kullanıcı olarak açılır; SOC rolü yönetici onayından sonra verilir.",
  },
];

type StatusState =
  | { kind: "loading" }
  | { kind: "error"; message: string; disabled: boolean }
  | { kind: "ready"; status: RegistrationStatus };

function AccountLinks() {
  return (
    <p>
      Zaten hesabınız var mı?{" "}
      <Link to="/login" className="text-accent hover:underline">
        Giriş yapın
      </Link>
    </p>
  );
}

export function RegisterPage() {
  const { status: authStatus } = useAuth();
  const navigate = useNavigate();

  const [registration, setRegistration] = useState<StatusState>({ kind: "loading" });
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [requestedRole, setRequestedRole] = useState<RequestedRole>("user");
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [serverFieldErrors, setServerFieldErrors] = useState<readonly FieldError[]>([]);
  const [submitting, setSubmitting] = useState(false);

  const loadStatus = useCallback(async (isActive: () => boolean = () => true) => {
    setRegistration({ kind: "loading" });
    try {
      const status = await fetchRegistrationStatus();
      if (isActive()) setRegistration({ kind: "ready", status });
    } catch (err) {
      if (!isActive()) return;
      const disabled = err instanceof AccountApiError && err.code === "http-404";
      setRegistration({
        kind: "error",
        disabled,
        message: disabled
          ? "Bu sunucuda yeni hesap kaydı şu anda kapalı."
          : describeAccountError(err),
      });
    }
  }, []);

  useEffect(() => {
    let active = true;
    void loadStatus(() => active);
    return () => {
      active = false;
    };
  }, [loadStatus]);

  if (authStatus === "authenticated") {
    return <Navigate to="/" replace />;
  }

  function validate(): FieldErrors {
    const errors: FieldErrors = {};
    const u = validateUsername(username);
    if (u) errors.username = u;
    const e = validateEmail(email);
    if (e) errors.email = e;
    const p = validatePassword(password, { username, email });
    if (p) errors.password = p;
    const c = validatePasswordConfirmation(password, confirm);
    if (c) errors.confirm = c;
    return errors;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setFormError(null);
    setServerFieldErrors([]);
    const errors = validate();
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;

    const normalizedEmail = email.trim();
    setSubmitting(true);
    try {
      const result = await registerAccount({
        username: username.trim(),
        email: normalizedEmail,
        password,
        requested_role: requestedRole,
      });
      const state: VerifyEmailLocationState = {
        email: normalizedEmail,
        notice: result.email_delivery === "configured" ? "registered" : "registered-no-delivery",
      };
      navigate("/verify-email", { state });
    } catch (err) {
      if (err instanceof AccountApiError && err.code === "registration-closed") {
        // Closed while the form was open: show the closed page instead.
        setPassword("");
        setConfirm("");
        setRegistration({
          kind: "ready",
          status: { registration_enabled: false, email_delivery: "not_configured" },
        });
      } else if (err instanceof AccountApiError && err.code === "username-taken") {
        setFieldErrors({ username: err.message });
      } else {
        setFormError(describeAccountError(err));
        if (err instanceof AccountApiError) setServerFieldErrors(err.fieldErrors);
      }
    } finally {
      setSubmitting(false);
    }
  }

  if (registration.kind === "loading") {
    return <LoadingState label="Kayıt durumu kontrol ediliyor…" />;
  }

  if (registration.kind === "error") {
    return (
      <AuthCard title="IOC Enricher — Hesap Oluştur" footer={<AccountLinks />}>
        <FormAlert tone={registration.disabled ? "info" : "error"} testId="register-status-error">
          {registration.message}
        </FormAlert>
        {!registration.disabled ? (
          <button
            type="button"
            onClick={() => void loadStatus()}
            className="w-full rounded-md border border-surface-border bg-surface px-4 py-2 text-sm text-slate-200 hover:border-accent/50"
          >
            Tekrar dene
          </button>
        ) : null}
      </AuthCard>
    );
  }

  if (!registration.status.registration_enabled) {
    return (
      <AuthCard title="IOC Enricher — Hesap Oluştur" footer={<AccountLinks />}>
        <FormAlert tone="info" testId="register-closed">
          Bu sunucuda yeni hesap kaydı şu anda kapalı. Hesaba ihtiyacınız varsa sistem
          yöneticinizle iletişime geçin.
        </FormAlert>
      </AuthCard>
    );
  }

  const deliveryConfigured = registration.status.email_delivery === "configured";

  return (
    <AuthCard
      title="IOC Enricher — Hesap Oluştur"
      description="Yeni hesaplar Normal Kullanıcı rolüyle açılır. SOC Ekip Üyesi rolü bir yöneticinin onayıyla verilir; Yönetici rolü kayıtla alınamaz."
      footer={<AccountLinks />}
    >
      {!deliveryConfigured ? (
        <FormAlert tone="warning" testId="register-no-delivery">
          Sunucuda e-posta gönderimi yapılandırılmamış. Hesap oluşturulabilir ancak doğrulama
          kodu e-postayla gönderilmez; e-posta doğrulanmadan giriş yapılamaz. Doğrulama için
          sistem yöneticinizle iletişime geçin.
        </FormAlert>
      ) : null}
      <form className="space-y-4" onSubmit={handleSubmit} noValidate aria-label="Kayıt formu">
        <TextField
          id="register-username"
          label="Kullanıcı adı"
          value={username}
          onChange={setUsername}
          autoComplete="username"
          maxLength={32}
          error={fieldErrors.username}
          hint="3–32 karakter; harf, rakam, nokta, alt çizgi veya tire."
        />
        <TextField
          id="register-email"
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
          id="register-password"
          label="Parola"
          type="password"
          value={password}
          onChange={setPassword}
          autoComplete="new-password"
          maxLength={PASSWORD_MAX_LENGTH}
          error={fieldErrors.password}
          describedBy="register-password-requirements"
        />
        <PasswordRequirementList
          id="register-password-requirements"
          password={password}
          context={{ username, email }}
        />
        <TextField
          id="register-password-confirm"
          label="Parola (tekrar)"
          type="password"
          value={confirm}
          onChange={setConfirm}
          autoComplete="new-password"
          maxLength={PASSWORD_MAX_LENGTH}
          error={fieldErrors.confirm}
        />

        <fieldset className="space-y-2" data-testid="register-account-type">
          <legend className="mb-1 text-sm font-medium text-slate-200">Hesap türü</legend>
          {ACCOUNT_TYPES.map((type) => (
            <label
              key={type.value}
              htmlFor={`register-type-${type.value}`}
              className={`flex cursor-pointer gap-3 rounded-md border px-3 py-2 ${
                requestedRole === type.value
                  ? "border-accent/60 bg-accent/5"
                  : "border-surface-border bg-surface"
              }`}
            >
              <input
                id={`register-type-${type.value}`}
                type="radio"
                name="register-account-type"
                value={type.value}
                checked={requestedRole === type.value}
                onChange={() => setRequestedRole(type.value)}
                className="mt-1 accent-[var(--color-accent,#3b82f6)]"
              />
              <span>
                <span className="block text-sm text-slate-100">{type.label}</span>
                <span className="block text-xs text-slate-400">{type.hint}</span>
              </span>
            </label>
          ))}
        </fieldset>

        {formError ? (
          <FormAlert tone="error" testId="register-error">
            {formError}
            <FieldErrorList errors={serverFieldErrors} labels={FIELD_LABELS} />
          </FormAlert>
        ) : null}

        <SubmitButton
          busy={submitting}
          label="Hesap Oluştur"
          busyLabel="Hesap oluşturuluyor…"
          testId="register-submit"
        />
      </form>
    </AuthCard>
  );
}
