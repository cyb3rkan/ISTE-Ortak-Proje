/**
 * Hesap ekranlarının (giriş, kayıt, e-posta doğrulama, parola sıfırlama)
 * ortak yapı taşları. Görsel dil mevcut giriş kartıyla aynıdır.
 */

import type { ReactNode } from "react";

import { passwordRequirements } from "@/auth/accountValidation";
import type { PasswordContext } from "@/auth/accountValidation";

interface AuthCardProps {
  title: string;
  description?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
}

export function AuthCard({ title, description, children, footer }: AuthCardProps) {
  return (
    <div className="flex min-h-[70vh] items-center justify-center">
      <section className="w-full max-w-md rounded-lg border border-surface-border bg-surface-raised">
        <header className="border-b border-surface-border px-5 py-4">
          <div className="flex items-center gap-2">
            <span className="text-accent text-lg font-bold" aria-hidden>
              ◆
            </span>
            <h1 className="text-sm font-semibold text-slate-100">{title}</h1>
          </div>
          {description ? <p className="mt-2 text-xs text-slate-400">{description}</p> : null}
        </header>
        <div className="space-y-4 p-5">{children}</div>
        {footer ? (
          <footer className="space-y-1 border-t border-surface-border px-5 py-3 text-xs text-slate-400">
            {footer}
          </footer>
        ) : null}
      </section>
    </div>
  );
}

interface TextFieldProps {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  type?: "text" | "email" | "password";
  autoComplete?: string;
  inputMode?: "text" | "email" | "numeric";
  maxLength?: number;
  error?: string | null;
  hint?: ReactNode;
  describedBy?: string;
  disabled?: boolean;
}

export function TextField({
  id,
  label,
  value,
  onChange,
  type = "text",
  autoComplete,
  inputMode,
  maxLength,
  error,
  hint,
  describedBy,
  disabled,
}: TextFieldProps) {
  const errorId = `${id}-error`;
  const hintId = `${id}-hint`;
  const describedByIds = [error ? errorId : null, hint ? hintId : null, describedBy ?? null]
    .filter(Boolean)
    .join(" ");

  return (
    <div>
      <label htmlFor={id} className="text-xs font-medium text-slate-400">
        {label}
      </label>
      <input
        id={id}
        name={id}
        type={type}
        autoComplete={autoComplete}
        inputMode={inputMode}
        maxLength={maxLength}
        required
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedByIds || undefined}
        data-testid={id}
        className={`mt-1 w-full rounded-md border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-accent focus:outline-hidden disabled:opacity-60 ${
          error ? "border-risk-critical/60" : "border-surface-border"
        }`}
      />
      {hint ? (
        <div id={hintId} className="mt-1 text-[11px] text-slate-500">
          {hint}
        </div>
      ) : null}
      {error ? (
        <p id={errorId} className="mt-1 text-xs text-risk-critical">
          {error}
        </p>
      ) : null}
    </div>
  );
}

type AlertTone = "error" | "success" | "info" | "warning";

const TONE_CLASSES: Record<AlertTone, string> = {
  error: "border-risk-critical/40 bg-risk-critical/10 text-risk-critical",
  success: "border-risk-low/40 bg-risk-low/10 text-risk-low",
  info: "border-accent/40 bg-accent/10 text-slate-200",
  warning: "border-risk-medium/40 bg-risk-medium/10 text-risk-medium",
};

interface FormAlertProps {
  tone: AlertTone;
  children: ReactNode;
  testId?: string;
}

/** Hata için `role="alert"`, diğer durumlar için `role="status"` kullanır. */
export function FormAlert({ tone, children, testId }: FormAlertProps) {
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      data-testid={testId}
      className={`rounded-md border px-3 py-2 text-xs ${TONE_CLASSES[tone]}`}
    >
      {children}
    </div>
  );
}

interface SubmitButtonProps {
  busy: boolean;
  label: string;
  busyLabel: string;
  testId?: string;
}

export function SubmitButton({ busy, label, busyLabel, testId }: SubmitButtonProps) {
  return (
    <button
      type="submit"
      disabled={busy}
      aria-busy={busy || undefined}
      data-testid={testId}
      className="w-full rounded-md bg-accent px-4 py-2 text-sm font-semibold text-slate-900 transition hover:bg-accent/90 disabled:cursor-not-allowed disabled:opacity-60"
    >
      {busy ? busyLabel : label}
    </button>
  );
}

interface PasswordRequirementListProps {
  id: string;
  password: string;
  context: PasswordContext;
}

/** Kullanıcı yazarken güncellenen, backend politikasıyla aynı gereksinim listesi. */
export function PasswordRequirementList({ id, password, context }: PasswordRequirementListProps) {
  return (
    <ul id={id} aria-label="Parola gereksinimleri" className="space-y-0.5 text-xs">
      {passwordRequirements(password, context).map((req) => (
        <li
          key={req.id}
          className={`flex items-center gap-1.5 ${req.met ? "text-risk-low" : "text-slate-400"}`}
        >
          <span aria-hidden className="inline-block w-3 text-center">
            {req.met ? "✓" : "○"}
          </span>
          {req.label}
          <span className="sr-only">{req.met ? " (karşılandı)" : " (karşılanmadı)"}</span>
        </li>
      ))}
    </ul>
  );
}

/** `request-validation` hatasında backend'in alan listesini (loc → alan adı) gösterir. */
export function FieldErrorList({
  errors,
  labels,
}: {
  errors: readonly { field: string; message: string }[];
  labels: Readonly<Record<string, string>>;
}) {
  if (errors.length === 0) return null;
  return (
    <ul className="mt-1 list-disc space-y-0.5 pl-4">
      {errors.map((e, i) => (
        <li key={`${e.field}-${i}`}>
          {labels[e.field] ?? e.field}: {e.message}
        </li>
      ))}
    </ul>
  );
}
