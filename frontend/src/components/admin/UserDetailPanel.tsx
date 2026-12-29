/**
 * Hesap paneli: masaüstünde tablonun yanında, telefonda tam ekran pencere.
 *
 *  - Açılınca odak başlığa gider; Esc önce silme penceresini, yoksa paneli
 *    kapatır. Odağın açıldığı satıra dönmesini UsersTab yönetir.
 *  - Rol, SOC talebi, güvenlik işlemleri, pasifleştirme (kısa onay, isteğe
 *    bağlı sebep) ve silme (kullanıcı adı yazılarak) buradadır. Silme ve
 *    Yönetici rolü yalnızca Sistem Yöneticisine gösterilir; kilitli hesapta rol
 *    seçimi yer almaz. Kurallar backend'inkileri yansıtır.
 *  - "Bu hesabın hareketleri": hesaba yapılanlar ve hesabın yaptıkları
 *    (GET /admin/audit?account_id=…).
 */
import { useEffect, useId, useRef, useState } from "react";

import { deleteUser, describeAdminError, setUserActive, setUserRole } from "@/auth/adminUsersApi";
import type { AdminUser, AssignableRole, AuthUser } from "@/auth/authTypes";
import { roleLabel } from "@/auth/roleLabels";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";

import { AccountSecurityActions } from "./AccountSecurityActions";
import { AuditEntryList } from "./AuditEntryList";
import { ConfirmBox } from "./ConfirmBox";
import { DeleteAccountDialog } from "./DeleteAccountDialog";
import { RoleRequestDecision } from "./RoleRequestDecision";
import {
  ASSIGNABLE_ROLES,
  Avatar,
  BTN,
  BTN_DANGER,
  BTN_PRIMARY,
  Pill,
  accessRules,
  formatDate,
  lastLoginLabel,
  roleTone,
} from "./adminShared";
import { useAuditPage } from "./useAuditPage";

interface Props {
  user: AdminUser;
  actor: AuthUser;
  mode: "side" | "sheet";
  onClose: () => void;
  onUpdated: (user: AdminUser, message?: string) => void;
  onDeleted: (user: AdminUser) => void;
  onShowAudit: (accountId: number) => void;
}

function asRole(role: string): AssignableRole {
  return (ASSIGNABLE_ROLES as readonly string[]).includes(role) ? (role as AssignableRole) : "user";
}

const REASON_MAX = 120;

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mt-4 border-t border-surface-border pt-4">
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">{title}</h3>
      {children}
    </section>
  );
}

export function UserDetailPanel({ user, actor, mode, onClose, onUpdated, onDeleted, onShowAudit }: Props) {
  const headingId = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const rules = accessRules(user, actor);
  const [role, setRole] = useState<AssignableRole>(asRole(user.role));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDeactivate, setConfirmDeactivate] = useState(false);
  const [reason, setReason] = useState("");
  const reasonId = useId();
  const statusButtonRef = useRef<HTMLButtonElement>(null);
  const refocusStatus = useRef(false);
  const [deleting, setDeleting] = useState(false);
  const activityQuery = { limit: 10, offset: 0, accountId: user.id };
  const activity = useAuditPage(activityQuery);

  useEffect(() => setRole(asRole(user.role)), [user.role]);
  useEffect(() => {
    setError(null);
    setConfirmDeactivate(false);
    setDeleting(false);
    headingRef.current?.focus();
  }, [user.id]);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      event.preventDefault();
      if (deleting) setDeleting(false);
      else onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [deleting, onClose]);

  // The confirmation replaced the button: give the focus back once it closes.
  useEffect(() => {
    if (confirmDeactivate || busy || !refocusStatus.current) return;
    refocusStatus.current = false;
    statusButtonRef.current?.focus();
  }, [confirmDeactivate, busy]);

  function closeDeactivate() {
    refocusStatus.current = true;
    setReason("");
    setConfirmDeactivate(false);
  }

  async function run(action: () => Promise<AdminUser>, message: string) {
    setBusy(true);
    setError(null);
    try {
      onUpdated(await action(), message);
      activity.reload();
    } catch (err) {
      setError(describeAdminError(err));
    } finally {
      setBusy(false);
    }
  }

  async function confirmDelete() {
    setBusy(true);
    setError(null);
    try {
      await deleteUser(user.id);
      setDeleting(false);
      onDeleted(user);
    } catch (err) {
      setDeleting(false);
      setError(describeAdminError(err));
    } finally {
      setBusy(false);
    }
  }

  const body = (
    <>
      <div className="flex items-start gap-3">
        <Avatar username={user.username} size="lg" />
        <div className="min-w-0 flex-1">
          <h2 id={headingId} ref={headingRef} tabIndex={-1} className="wrap-anywhere text-lg font-bold text-slate-100 outline-none">
            {user.username}
          </h2>
          <p className="wrap-anywhere text-xs text-slate-400">{user.email}</p>
        </div>
        <button type="button" onClick={onClose} aria-label="Paneli kapat" className={`${BTN} h-9 w-9 px-0`}>
          <span aria-hidden="true">✕</span>
        </button>
      </div>

      <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
        <dt className="text-slate-400">Hesap no</dt>
        <dd className="tabular-nums text-slate-200">#{user.id}</dd>
        <dt className="text-slate-400">Rol</dt>
        <dd><Pill tone={roleTone(user.role)}>{roleLabel(user.role)}</Pill></dd>
        <dt className="text-slate-400">Durum</dt>
        <dd><Pill tone={user.is_active ? "ok" : "off"}>{user.is_active ? "Etkin" : "Pasif"}</Pill></dd>
        <dt className="text-slate-400">E-posta</dt>
        <dd>
          <Pill tone={user.email_verified ? "ok" : "warn"}>{user.email_verified ? "Doğrulandı" : "Doğrulanmadı"}</Pill>
        </dd>
        <dt className="text-slate-400">MFA</dt>
        <dd>
          {user.mfa_enabled === undefined ? (
            <span className="text-slate-500">—</span>
          ) : (
            <Pill tone={user.mfa_enabled ? "ok" : "neutral"}>{user.mfa_enabled ? "MFA açık" : "MFA kapalı"}</Pill>
          )}
        </dd>
        <dt className="text-slate-400">Son giriş</dt>
        <dd className="text-slate-200">{lastLoginLabel(user)}</dd>
        <dt className="text-slate-400">Kayıt</dt>
        <dd className="text-slate-200">{formatDate(user.created_at)}</dd>
      </dl>

      {user.requested_role ? (
        <div data-testid="role-request" className="mt-4 rounded-xl border border-amber-400/35 bg-amber-400/5 p-3">
          <p className="font-medium text-amber-200">{roleLabel(user.requested_role)} olmak istiyor</p>
          <p className="mb-2.5 mt-0.5 text-xs text-slate-400">Onaylarsanız teknik SOC raporunu görür.</p>
          <RoleRequestDecision key={user.id} user={user} locked={rules.locked} onUpdated={onUpdated} stretch />
        </div>
      ) : null}

      {rules.lockReason ? <p className="mt-3 text-xs text-slate-400">{rules.lockReason}</p> : null}

      {!rules.locked ? (
        <Section title="Rol">
          <fieldset disabled={busy}>
            <legend className="sr-only">Rol</legend>
            <div className={`grid gap-1.5 ${rules.roleOptions.length === 2 ? "grid-cols-2" : "grid-cols-3"}`} role="radiogroup" aria-label="Rol">
              {rules.roleOptions.map((r) => (
                <label
                  key={r}
                  className={`flex min-h-10 cursor-pointer items-center justify-center rounded-lg border px-1 text-center text-xs transition has-[:disabled]:cursor-not-allowed has-[:disabled]:opacity-50 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-accent ${
                    role === r ? "border-accent bg-accent/15 text-slate-100" : "border-surface-border text-slate-300 hover:border-accent/40"
                  }`}
                >
                  <input
                    type="radio"
                    name={`role-${user.id}`}
                    value={r}
                    checked={role === r}
                    onChange={() => setRole(r)}
                    className="sr-only"
                  />
                  {roleLabel(r)}
                </label>
              ))}
            </div>
          </fieldset>
          <button
            type="button"
            disabled={busy || role === user.role}
            onClick={() => void run(() => setUserRole(user.id, role), `${user.username}: rol ${roleLabel(role)} olarak güncellendi.`)}
            className={`${BTN_PRIMARY} mt-2 w-full`}
          >
            Rolü kaydet
          </button>
          <p className="mt-1.5 text-xs text-slate-500">Değişiklik denetim kaydına yazılır. Bekleyen SOC talebi de kapanır.</p>
        </Section>
      ) : null}

      <Section title="Güvenlik işlemleri">
        <AccountSecurityActions user={user} locked={rules.locked} onUpdated={onUpdated} onDone={activity.reload} />
      </Section>

      <Section title="Bu hesabın hareketleri">
        <div data-testid="admin-user-activity">
          {activity.state.kind === "loading" || activity.state.kind === "idle" ? (
            <LoadingState label="Hareketler yükleniyor…" />
          ) : activity.state.kind === "error" ? (
            <ErrorState message={activity.state.message} onRetry={activity.reload} />
          ) : activity.state.page.entries.length === 0 ? (
            <EmptyState title="Bu hesap için kayıt yok." />
          ) : (
            <AuditEntryList entries={activity.state.page.entries} accountId={user.id} />
          )}
        </div>
        <button type="button" onClick={() => onShowAudit(user.id)} className="mt-2 text-xs font-medium text-accent hover:underline">
          Tümünü denetim kaydında gör →
        </button>
      </Section>

      <Section title="Tehlikeli işlemler">
        <div className="space-y-3 rounded-xl border border-red-500/25 bg-red-500/5 p-3">
          {confirmDeactivate ? (
            <ConfirmBox
              testId="admin-deactivate-confirm"
              question={`${user.username} pasifleştirilsin mi? Açık oturumları kapanır.`}
              confirmLabel="Evet, pasifleştir"
              onCancel={closeDeactivate}
              onConfirm={() => {
                closeDeactivate();
                void run(() => setUserActive(user.id, false, reason), `${user.username}: hesap pasifleştirildi.`);
              }}
            >
              <label htmlFor={reasonId} className="block text-xs text-slate-300">
                Sebep (isteğe bağlı)
              </label>
              <input
                id={reasonId}
                type="text"
                value={reason}
                maxLength={REASON_MAX}
                autoComplete="off"
                onChange={(e) => setReason(e.target.value)}
                aria-describedby={`${reasonId}-hint`}
                className="min-h-9 w-full rounded-lg border border-surface-border bg-surface px-2 text-sm text-slate-100"
              />
              <p id={`${reasonId}-hint`} className="text-xs text-amber-200">
                Kişisel bilgi yazmayın; sebep denetim kaydında kalır. En fazla {REASON_MAX} karakter.
              </p>
            </ConfirmBox>
          ) : (
            <div className="flex items-center justify-between gap-3">
              <div>
                <p className="text-sm font-medium text-slate-100">{user.is_active ? "Hesabı pasifleştir" : "Hesabı etkinleştir"}</p>
                <p className="text-xs text-slate-400">{user.is_active ? "Giriş yapamaz; geri açılabilir." : "Yeniden giriş yapabilir."}</p>
              </div>
              <button
                ref={statusButtonRef}
                type="button"
                disabled={busy || rules.locked}
                onClick={() =>
                  user.is_active
                    ? setConfirmDeactivate(true)
                    : void run(() => setUserActive(user.id, true), `${user.username}: hesap etkinleştirildi.`)
                }
                className={`${BTN} shrink-0`}
              >
                {user.is_active ? "Hesabı pasifleştir" : "Hesabı etkinleştir"}
              </button>
            </div>
          )}
          {rules.canDelete ? (
            <div className="flex items-center justify-between gap-3">
              <div>
                <p className="text-sm font-medium text-red-200">Hesabı sil</p>
                <p className="text-xs text-slate-400">Geri alınamaz.</p>
              </div>
              <button type="button" disabled={busy || rules.locked} onClick={() => setDeleting(true)} className={BTN_DANGER}>
                Hesabı sil
              </button>
            </div>
          ) : null}
        </div>
      </Section>

      {error ? (
        <p role="alert" className="mt-3 text-sm text-red-300">
          {error}
        </p>
      ) : null}

      {deleting ? (
        <DeleteAccountDialog
          username={user.username}
          busy={busy}
          onConfirm={() => void confirmDelete()}
          onCancel={() => setDeleting(false)}
        />
      ) : null}
    </>
  );

  if (mode === "sheet") {
    return (
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={headingId}
        data-testid="admin-user-panel"
        className="fixed inset-0 z-50 overflow-y-auto bg-[#0d0d1c]/95 p-4 pb-24 backdrop-blur"
      >
        {body}
      </div>
    );
  }
  return (
    <aside aria-labelledby={headingId} data-testid="admin-user-panel" className="glass sticky top-4 rounded-2xl p-5">
      {body}
    </aside>
  );
}
