/**
 * Hesap formları için istemci tarafı doğrulama.
 *
 * Kurallar docs/tr/security/accounts-api-contract.md ile birebir aynıdır;
 * yalnızca erken geri bildirim içindir. Asıl doğrulama backend'de zorunludur
 * (422 `request-validation`).
 */

export const USERNAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$/;
export const EMAIL_MAX_LENGTH = 254;
export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;
/** 8 haneli kod (backend: routers/accounts.py CODE_DIGITS). */
export const CODE_LENGTH = 8;
export const CODE_PATTERN = /^\d{8}$/;

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export interface PasswordContext {
  username?: string;
  email?: string;
}

export interface PasswordRequirement {
  id: string;
  label: string;
  met: boolean;
}

function emailLocalPart(email: string | undefined): string {
  const trimmed = (email ?? "").trim();
  const at = trimmed.indexOf("@");
  return at > 0 ? trimmed.slice(0, at) : "";
}

export function passwordRequirements(
  password: string,
  context: PasswordContext = {},
): PasswordRequirement[] {
  const lower = password.toLowerCase();
  const username = (context.username ?? "").trim().toLowerCase();
  const local = emailLocalPart(context.email).toLowerCase();
  return [
    {
      id: "length",
      label: `${PASSWORD_MIN_LENGTH}–${PASSWORD_MAX_LENGTH} karakter`,
      met:
        password.length >= PASSWORD_MIN_LENGTH &&
        password.length <= PASSWORD_MAX_LENGTH &&
        password.trim().length > 0,
    },
    {
      id: "personal",
      label: "Kullanıcı adını veya e-postanın @ öncesini içermez",
      met:
        password.length > 0 &&
        !(username && lower.includes(username)) &&
        !(local && lower.includes(local)),
    },
  ];
}

export function validateUsername(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return "Kullanıcı adı gerekli.";
  if (!USERNAME_PATTERN.test(trimmed)) {
    return "Kullanıcı adı 3–32 karakter olmalı; harf veya rakamla başlamalı ve yalnızca harf, rakam, nokta, alt çizgi ya da tire içermelidir.";
  }
  return null;
}

export function validateEmail(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return "E-posta gerekli.";
  if (trimmed.length > EMAIL_MAX_LENGTH || !EMAIL_PATTERN.test(trimmed)) {
    return "Geçerli bir e-posta adresi girin (ör. ad@example.com).";
  }
  return null;
}

export function validatePassword(value: string, context: PasswordContext = {}): string | null {
  if (!value) return "Parola gerekli.";
  if (passwordRequirements(value, context).some((req) => !req.met)) {
    return "Parola, listelenen gereksinimlerin tümünü karşılamalı.";
  }
  return null;
}

export function validatePasswordConfirmation(password: string, confirmation: string): string | null {
  if (!confirmation) return "Parolayı tekrar girin.";
  if (password !== confirmation) return "Parolalar eşleşmiyor.";
  return null;
}

export function validateCode(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return "Doğrulama kodu gerekli.";
  if (!CODE_PATTERN.test(trimmed)) return "Kod 8 haneli bir sayı olmalıdır.";
  return null;
}
