/**
 * Hesap paneli: masaüstünde tablonun yanında, telefonda tam ekran pencere.
 *
 *  - Açılınca odak başlığa gider; Esc önce silme penceresini, yoksa paneli
 *    kapatır. Odağın açıldığı satıra dönmesini UsersTab yönetir.
 *  - Hangi işlemin görüneceğine `accessRules` karar verir: Yönetici, normal ve
 *    SOC hesaplarını yönetir; Sistem Yöneticisi, Yönetici hesaplarını yönetir,
 *    diğer hesapları yalnızca Yönetici yapabilir veya silebilir. Yapılamayan
 *    işlem hiç gösterilmez. Kurallar backend'inkileri yansıtır.
 *  - "Bu hesabın hareketleri": hesaba yapılanlar ve hesabın yaptıkları
 *    (GET /admin/audit?account_id=…). Yönetici, yönetici hesaplarının kayıtlarını
 *    göremez; o hesaplarda bölüm yoktur.
 */
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { flushSync } from "react-dom";

import { adminLevel, isSystemAdmin } from "@/auth/adminLevel";
import { deleteUser, describeAdminError, setUserActive, setUserRole } from "@/auth/adminUsersApi";
import type { AdminUser, AuthUser } from "@/auth/authTypes";
import { roleLabel } from "@/auth/roleLabels";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";

import { AccountSecurityActions } from "./AccountSecurityActions";
import { AuditEntryList } from "./AuditEntryList";
import { ConfirmBox } from "./ConfirmBox";
import { DeleteAccountDialog } from "./DeleteAccountDialog";
import { DemoteAction, PromoteAction } from "./ManagerDutyActions";
import { RolePicker } from "./RolePicker";
import { RoleRequestDecision } from "./RoleRequestDecision";
import {
  ACCOUNT_ROLES,
  Avatar,
  BTN,
  BTN_DANGER,
  BTN_PRIMARY,
  Pill,
  accessRules,
  formatDate,
  lastLoginLabel,
  roleTone,
  type AccountRole,
} from "./adminShared";
import { UserUsage } from "./UserUsage";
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

function asRole(role: string): AccountRole {
  return ACCOUNT_ROLES.find((r) => r === role) ?? "user";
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
  const [role, setRole] = useState<AccountRole>(asRole(user.role));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDeactivate, setConfirmDeactivate] = useState(false);
  const [reason, setReason] = useState("");
  const reasonId = useId();
  const statusButtonRef = useRef<HTMLButtonElement>(null);
  const refocusStatus = useRef(false);
  const [deleting, setDeleting] = useState(false);
  const deleteButtonRef = useRef<HTMLButtonElement>(null);
  const refocusDelete = useRef(false);
  const showActivity = isSystemAdmin(actor) || user.role !== "admin";
  const activity = useAuditPage(showActivity ? { limit: 10, offset: 0, accountId: user.id } : null);

  useEffect(() => setRole(asRole(user.role)), [user.role]);
  useEffect(() => {
    setError(null);
    setConfirmDeactivate(false);
    setDeleting(false);
    headingRef.current?.focus();
  }, [user.id]);

  const closeDelete = useCallback(() => {
    refocusDelete.current = true;
    setDeleting(false);
  }, []);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      event.preventDefault();
      if (deleting) closeDelete();
      else onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [deleting, closeDelete, onClose]);

  // The confirmation replaced the button: give the focus back once it closes.
  useEffect(() => {
    if (confirmDeactivate || busy || !refocusStatus.current) return;
    refocusStatus.current = false;
    statusButtonRef.current?.focus();
  }, [confirmDeactivate, busy]);

  // The page is inert until the delete dialog has gone.
  useEffect(() => {
    if (deleting || busy || !refocusDelete.current) return;
    refocusDelete.current = false;
    deleteButtonRef.current?.focus();
  }, [deleting, busy]);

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

  async function confirmDelete(releaseUsername: boolean) {
    setBusy(true);
    setError(null);
    try {
      await deleteUser(user.id, releaseUsername);
      // Close first: the result message cannot take the focus while the page is inert.
      flushSync(() => setDeleting(false));
      onDeleted(user);
    } catch (err) {
      closeDelete();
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

      {rules.canChangeRole && user.requested_role ? (
        <div data-testid="role-request" className="mt-4 rounded-xl border border-amber-400/35 bg-amber-400/5 p-3">
          <p className="font-medium text-amber-200">{roleLabel(user.requested_role)} olmak istiyor</p>
          <p className="mb-2.5 mt-0.5 text-xs text-slate-400">Onaylarsanız teknik SOC raporunu görür.</p>
          <RoleRequestDecision key={user.id} user={user} onUpdated={onUpdated} stretch />
        </div>
      ) : null}

      {rules.lockReason ? <p className="mt-3 text-xs text-slate-400">{rules.lockReason}</p> : null}

      {rules.canChangeRole ? (
        <Section title="Rol">
          <RolePicker label="Rol" name={`role-${user.id}`} roles={ACCOUNT_ROLES} value={role} disabled={busy} onChange={setRole} />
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

      {rules.canPromote ? (
        <Section title="Yöneticilik">
          <PromoteAction
            user={user}
            busy={busy}
            onPromote={() =>
              void run(
                () => setUserRole(user.id, "admin"),
                `${user.username} artık Yönetici. Hesabı Yöneticiler sayfasında bulabilirsiniz.`,
              )
            }
          />
        </Section>
      ) : null}

      {rules.canDemote ? (
        <Section title="Görevden alma">
          <DemoteAction
            user={user}
            busy={busy}
            onDemote={(next) =>
              void run(
                () => setUserRole(user.id, next),
                `${user.username} görevden alındı; yeni rolü ${roleLabel(next)}. Hesabı Hesaplar sayfasında bulabilirsiniz.`,
              )
            }
          />
        </Section>
      ) : null}

      {rules.canManage ? (
        <Section title="Güvenlik işlemleri">
          <AccountSecurityActions user={user} onUpdated={onUpdated} onDone={activity.reload} />
        </Section>
      ) : null}

      {adminLevel(actor) === "manager" && user.role !== "admin" ? (
        <Section title="Kullanım">
          <UserUsage key={user.id} userId={user.id} />
        </Section>
      ) : null}

      {showActivity ? (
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
      ) : null}

      {rules.canManage || rules.canDelete ? (
        <Section title="Tehlikeli işlemler">
          <div className="space-y-3 rounded-xl border border-red-500/25 bg-red-500/5 p-3">
            {!rules.canManage ? null : confirmDeactivate ? (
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
                  disabled={busy}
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
                <button ref={deleteButtonRef} type="button" disabled={busy} onClick={() => setDeleting(true)} className={BTN_DANGER}>
                  Hesabı sil
                </button>
              </div>
            ) : null}
          </div>
        </Section>
      ) : null}

      {error ? (
        <p role="alert" className="mt-3 text-sm text-red-300">
          {error}
        </p>
      ) : null}

      {deleting ? (
        <DeleteAccountDialog
          username={user.username}
          busy={busy}
          onConfirm={(releaseUsername) => void confirmDelete(releaseUsername)}
          onCancel={closeDelete}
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
