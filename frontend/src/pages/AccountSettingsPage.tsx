/**
 * "Hesabım" — `/settings/account`: the signed-in user manages their own
 * registered account (`/api/v1/me`, docs: SECURITY.md).
 *
 *  - Parola değiştir: diğer tüm oturumlar düşer, bu cihaz yeni token alır.
 *  - E-posta değiştir: kod YENİ adrese gider; adres kodla onaylanınca değişir.
 *    İstek yanıtı her durumda aynıdır (adres başka hesapta olabilir).
 *  - Tüm cihazlardan çık (bu cihaz dahil) ve hesabı sil (yönetici hariç).
 *  - Yönetici: hesapta önceden kalan provider key'leri görür ve siler (kaydedemez).
 *  - Env başlangıç yöneticisinin kayıtlı hesabı yoktur; bilgi mesajı görür.
 *
 * SECURITY: parolalar ve kodlar yalnızca bileşen state'inde, gönderilene
 * kadar tutulur; başarıdan sonra temizlenir, loglanmaz. Asıl kontroller
 * backend'dedir.
 */

import { useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { useNavigate } from "react-router";

import {
  PASSWORD_MAX_LENGTH,
  validateCode,
  validateEmail,
  validatePassword,
  validatePasswordConfirmation,
} from "@/auth/accountValidation";
import {
  changePassword,
  confirmEmailChange,
  deleteOwnAccount,
  requestEmailChange,
  requestSocRole,
  revokeAllSessions,
} from "@/auth/meApi";
import { sessionRoleLabel } from "@/auth/adminLevel";
import { setAccessToken } from "@/auth/tokenStore";
import { useAuth } from "@/auth/useAuth";
import { StoredKeysSection } from "@/components/account/StoredKeysSection";
import {
  FormAlert,
  PasswordRequirementList,
  SubmitButton,
  TextField,
} from "@/components/auth/AuthFormParts";
import { EmptyState } from "@/components/common/EmptyState";
import { describeError } from "@/lib/api";

type Message = { tone: "success" | "error" | "info"; text: string } | null;

function Section({ title, children, testId }: { title: string; children: ReactNode; testId: string }) {
  return (
    <section
      aria-label={title}
      data-testid={testId}
      className="space-y-3 rounded-lg border border-surface-border bg-surface-raised p-4"
    >
      <h2 className="font-medium text-slate-100">{title}</h2>
      {children}
    </section>
  );
}

function PasswordSection({ username, email }: { username: string; email: string }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<Message>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const problem =
      (current ? null : "Mevcut parolanızı girin.") ??
      validatePassword(next, { username, email }) ??
      validatePasswordConfirmation(next, confirm);
    if (problem) {
      setMessage({ tone: "error", text: problem });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      const result = await changePassword(current, next);
      setAccessToken(result.access_token);
      setCurrent("");
      setNext("");
      setConfirm("");
      setMessage({ tone: "success", text: "Parolanız değiştirildi. Diğer cihazlardaki oturumlar kapatıldı." });
    } catch (err) {
      setMessage({ tone: "error", text: describeError(err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section title="Parolamı değiştir" testId="account-password">
      <form className="space-y-3" onSubmit={submit} noValidate>
        <TextField id="account-current-password" label="Mevcut parola" type="password" value={current}
          onChange={setCurrent} autoComplete="current-password" maxLength={PASSWORD_MAX_LENGTH} />
        <TextField id="account-new-password" label="Yeni parola" type="password" value={next}
          onChange={setNext} autoComplete="new-password" maxLength={PASSWORD_MAX_LENGTH}
          describedBy="account-new-password-requirements" />
        <PasswordRequirementList id="account-new-password-requirements" password={next} context={{ username, email }} />
        <TextField id="account-new-password-confirm" label="Yeni parola (tekrar)" type="password" value={confirm}
          onChange={setConfirm} autoComplete="new-password" maxLength={PASSWORD_MAX_LENGTH} />
        {message ? <FormAlert tone={message.tone} testId="account-password-result">{message.text}</FormAlert> : null}
        <SubmitButton busy={busy} label="Parolayı değiştir" busyLabel="Değiştiriliyor…" testId="account-password-submit" />
      </form>
    </Section>
  );
}

function EmailSection({ email }: { email: string }) {
  const [newEmail, setNewEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [stage, setStage] = useState<"request" | "confirm">("request");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<Message>(null);

  async function submitRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const problem = validateEmail(newEmail) ?? (password ? null : "Mevcut parolanızı girin.");
    if (problem) {
      setMessage({ tone: "error", text: problem });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      await requestEmailChange(newEmail.trim(), password);
      setPassword("");
      setStage("confirm");
      setMessage({
        tone: "info",
        text: "İsteğiniz alındı. Adres kullanılabiliyorsa yeni adrese 8 haneli bir kod gönderildi.",
      });
    } catch (err) {
      setMessage({ tone: "error", text: describeError(err) });
    } finally {
      setBusy(false);
    }
  }

  async function submitCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const problem = validateCode(code);
    if (problem) {
      setMessage({ tone: "error", text: problem });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      await confirmEmailChange(code);
      setCode("");
      setStage("request");
      setNewEmail("");
      setMessage({ tone: "success", text: "E-posta adresiniz değiştirildi. Eski adresinize bilgi gönderildi." });
    } catch (err) {
      setMessage({ tone: "error", text: describeError(err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section title="E-postamı değiştir" testId="account-email">
      <p className="text-xs text-slate-400">
        Mevcut adres: <span className="font-mono text-slate-200">{email}</span>
      </p>
      {stage === "request" ? (
        <form className="space-y-3" onSubmit={submitRequest} noValidate>
          <TextField id="account-new-email" label="Yeni e-posta" type="email" inputMode="email"
            value={newEmail} onChange={setNewEmail} autoComplete="email" maxLength={254} />
          <TextField id="account-email-password" label="Mevcut parola" type="password" value={password}
            onChange={setPassword} autoComplete="current-password" maxLength={PASSWORD_MAX_LENGTH} />
          {message ? <FormAlert tone={message.tone} testId="account-email-result">{message.text}</FormAlert> : null}
          <SubmitButton busy={busy} label="Kod gönder" busyLabel="Gönderiliyor…" testId="account-email-submit" />
        </form>
      ) : (
        <form className="space-y-3" onSubmit={submitCode} noValidate>
          <TextField id="account-email-code" label="Yeni adrese gelen kod" inputMode="numeric" value={code}
            onChange={(v) => setCode(v.replace(/\D/g, "").slice(0, 8))} autoComplete="one-time-code" maxLength={8} />
          {message ? <FormAlert tone={message.tone} testId="account-email-result">{message.text}</FormAlert> : null}
          <SubmitButton busy={busy} label="Onayla" busyLabel="Onaylanıyor…" testId="account-email-confirm" />
        </form>
      )}
    </Section>
  );
}

/**
 * An everyday user asks for the SOC role. Nothing is granted here: the
 * request waits for an administrator (admin panel → "Bekleyen SOC talebi").
 */
function RoleRequestSection({ pending }: { pending: boolean }) {
  const [requested, setRequested] = useState(pending);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function send() {
    setBusy(true);
    setError(null);
    try {
      const result = await requestSocRole();
      setRequested(result.requested_role === "analyst");
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section title="SOC Ekip Üyesi rolü" testId="account-role-request">
      <p className="text-xs text-slate-400">
        SOC Ekip Üyeleri teknik SOC raporlarını görür. Bu rol yönetici onayıyla verilir; talebiniz
        onaylanana kadar mevcut rolünüzle devam edersiniz.
      </p>
      {error ? <FormAlert tone="error">{error}</FormAlert> : null}
      {requested ? (
        <p data-testid="role-request-pending" role="status" className="text-xs text-risk-medium">
          SOC Ekip Üyesi talebiniz bir yöneticinin onayını bekliyor.
        </p>
      ) : (
        <button type="button" disabled={busy} onClick={() => void send()} data-testid="role-request-submit"
          className="min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200 disabled:opacity-50">
          SOC Ekip Üyesi rolü talep et
        </button>
      )}
    </Section>
  );
}

function SessionsSection({ onSignedOut }: { onSignedOut: () => Promise<void> }) {
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function revoke() {
    setBusy(true);
    setError(null);
    try {
      await revokeAllSessions();
      await onSignedOut();
    } catch (err) {
      setError(describeError(err));
      setBusy(false);
    }
  }

  return (
    <Section title="Tüm cihazlardan çık" testId="account-sessions">
      <p className="text-xs text-slate-400">
        Bu cihaz dahil, hesabınızın açık olduğu her yerde oturum kapanır.
      </p>
      {error ? <FormAlert tone="error">{error}</FormAlert> : null}
      {armed ? (
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={busy} onClick={() => void revoke()} data-testid="account-sessions-confirm"
            className="min-h-9 rounded-md bg-risk-critical/80 px-3 text-xs font-medium text-white disabled:opacity-50">
            Evet, her yerden çık
          </button>
          <button type="button" disabled={busy} onClick={() => setArmed(false)}
            className="min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200">
            Vazgeç
          </button>
        </div>
      ) : (
        <button type="button" onClick={() => setArmed(true)} data-testid="account-sessions-revoke"
          className="min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200">
          Tüm cihazlardan çık
        </button>
      )}
    </Section>
  );
}

function DeleteSection({ onDeleted }: { onDeleted: () => Promise<void> }) {
  const [password, setPassword] = useState("");
  const [understood, setUnderstood] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!password || !understood) {
      setError("Mevcut parolanızı girin ve silme işlemini onaylayın.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await deleteOwnAccount(password);
      setPassword("");
      await onDeleted();
    } catch (err) {
      setError(describeError(err));
      setBusy(false);
    }
  }

  return (
    <Section title="Hesabımı sil" testId="account-delete">
      <p className="text-xs text-slate-400">
        Hesabınız, kayıtlı API key'leriniz ve bekleyen kodlarınız kalıcı olarak silinir. Bu işlem geri alınamaz.
      </p>
      <form className="space-y-3" onSubmit={submit} noValidate>
        <TextField id="account-delete-password" label="Mevcut parola" type="password" value={password}
          onChange={setPassword} autoComplete="current-password" maxLength={PASSWORD_MAX_LENGTH} />
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={understood} onChange={(e) => setUnderstood(e.target.checked)}
            data-testid="account-delete-understood" />
          Hesabımın kalıcı olarak silineceğini anlıyorum.
        </label>
        {error ? <FormAlert tone="error" testId="account-delete-error">{error}</FormAlert> : null}
        <button type="submit" disabled={busy} data-testid="account-delete-submit"
          className="min-h-9 rounded-md border border-risk-critical/40 px-3 text-xs text-risk-critical disabled:opacity-50">
          {busy ? "Siliniyor…" : "Hesabımı sil"}
        </button>
      </form>
    </Section>
  );
}

export function AccountSettingsPage() {
  const { status, user, logout } = useAuth();
  const navigate = useNavigate();

  async function signOutAndLeave() {
    // The server has already ended every session; this clears local state.
    await logout().catch(() => undefined);
    navigate("/login", { replace: true });
  }

  const header = (
    <div>
      <h1 className="text-xl font-bold text-slate-100">Hesabım</h1>
      {user ? (
        <p className="mt-1 text-sm text-slate-400" data-testid="account-identity">
          <span className="text-slate-200">{user.username}</span> · Rol: {sessionRoleLabel(user)}
        </p>
      ) : null}
    </div>
  );

  if (status !== "authenticated" || !user) {
    return (
      <div className="space-y-4">
        {header}
        <EmptyState title="Bu sayfa için oturum açmanız gerekir." description="Hesabınızı yönetmek için giriş yapın." />
      </div>
    );
  }

  // The env bootstrap admin has no stored account (and no e-mail).
  if (user.email === undefined) {
    return (
      <div className="space-y-4">
        {header}
        <EmptyState
          title="Bu hesap sunucu ortam değişkenleriyle yönetiliyor."
          description="Parola ve diğer ayarlar sunucu yapılandırmasından değiştirilir."
        />
      </div>
    );
  }

  return (
    <div className="max-w-2xl space-y-4">
      {header}
      <PasswordSection username={user.username} email={user.email} />
      <EmailSection email={user.email} />
      {user.role === "user" ? <RoleRequestSection pending={user.role_request === "analyst"} /> : null}
      <SessionsSection onSignedOut={signOutAndLeave} />
      {user.role === "admin" ? <StoredKeysSection /> : null}
      {user.role === "admin" ? (
        <FormAlert tone="info" testId="account-delete-admin-note">
          Yönetici hesabı kendini silemez; önce Sistem Yöneticisinin rolünüzü değiştirmesi gerekir.
        </FormAlert>
      ) : (
        <DeleteSection onDeleted={signOutAndLeave} />
      )}
    </div>
  );
}
