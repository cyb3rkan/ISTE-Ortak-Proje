/**
 * Yönetici kullanıcı yönetimi — `/admin/users`.
 *
 *  - Yalnızca `admin` rolündeki oturum için istek gönderilir; diğer roller
 *    bilgi mesajı görür. Asıl yetki kontrolü backend'dedir (bkz.
 *    docs/tr/security/accounts-api-contract.md) — burada gizlenen bir düğme
 *    güvenlik sınırı değildir.
 *  - SOC Ekip Üyesi talepleri onaylanır / reddedilir; rol atanır; hesap
 *    etkinleştirilir / pasifleştirilir.
 *  - Yönetici kendi hesabını değiştiremez. Admin hesaplarını değiştirmek ve
 *    Yönetici rolünü vermek yalnızca başlangıç (env) yöneticisine açıktır;
 *    arayüz bu kontrolleri yansıtır, backend zorlar.
 */

import { useCallback, useEffect, useMemo, useState } from "react";

import {
  decideRoleRequest,
  listAdminUsers,
  setUserActive,
  setUserRole,
} from "@/auth/adminUsersApi";
import type { AdminUser, AssignableRole, AuthUser } from "@/auth/authTypes";
import { roleLabel } from "@/auth/roleLabels";
import { useAuth } from "@/auth/useAuth";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { describeError } from "@/lib/api";
import { config } from "@/lib/config";

const ASSIGNABLE_ROLES: readonly AssignableRole[] = ["user", "analyst", "admin"];

type ListState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; users: AdminUser[] };

/** Env tabanlı başlangıç yöneticisi: e-postası olmayan tek admin oturumu. */
function isBootstrapAdmin(user: AuthUser): boolean {
  return user.role === "admin" && user.email === undefined;
}

function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString("tr-TR");
}

type BadgeTone = "neutral" | "ok" | "warn" | "off";

const BADGE_CLASSES: Readonly<Record<BadgeTone, string>> = {
  neutral: "bg-slate-700/50 text-slate-200",
  ok: "bg-emerald-500/10 text-emerald-300",
  warn: "bg-amber-500/10 text-amber-300",
  off: "bg-red-500/10 text-red-300",
};

interface BadgeProps {
  tone: BadgeTone;
  children: string;
  testId?: string;
}

function Badge({ tone, children, testId }: BadgeProps) {
  return (
    <span data-testid={testId} className={`rounded-sm px-1.5 py-0.5 text-xs ${BADGE_CLASSES[tone]}`}>
      {children}
    </span>
  );
}

interface UserRowProps {
  user: AdminUser;
  actor: AuthUser;
  onUpdated: (user: AdminUser, message: string) => void;
}

function UserRow({ user, actor, onUpdated }: UserRowProps) {
  const [role, setRole] = useState<AssignableRole>(
    (ASSIGNABLE_ROLES as readonly string[]).includes(user.role) ? (user.role as AssignableRole) : "user",
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if ((ASSIGNABLE_ROLES as readonly string[]).includes(user.role)) {
      setRole(user.role as AssignableRole);
    }
  }, [user.role]);

  const isSelf = user.username === actor.username;
  const bootstrap = isBootstrapAdmin(actor);
  const adminProtected = user.role === "admin" && !bootstrap;
  const locked = isSelf || adminProtected;
  const roleOptions = bootstrap ? ASSIGNABLE_ROLES : ASSIGNABLE_ROLES.filter((r) => r !== "admin");

  async function run(action: () => Promise<AdminUser>, message: string) {
    setBusy(true);
    setError(null);
    try {
      const updated = await action();
      onUpdated(updated, message);
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  const headingId = `admin-user-${user.id}`;

  return (
    <li
      className="rounded-lg border border-surface-border bg-surface-raised p-4"
      aria-labelledby={headingId}
      data-testid={`admin-user-${user.username}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 id={headingId} className="break-all font-medium text-slate-100">
            {user.username}
            {isSelf ? <span className="ml-2 text-xs text-slate-400">(siz)</span> : null}
          </h2>
          <p className="break-all text-xs text-slate-400">{user.email}</p>
          <p className="text-xs text-slate-500">Kayıt: {formatDate(user.created_at)}</p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          <Badge tone="neutral" testId="user-role">{roleLabel(user.role)}</Badge>
          <Badge tone={user.is_active ? "ok" : "off"}>{user.is_active ? "Etkin" : "Pasif"}</Badge>
          <Badge tone={user.email_verified ? "ok" : "warn"}>
            {user.email_verified ? "E-posta doğrulandı" : "E-posta doğrulanmadı"}
          </Badge>
        </div>
      </div>

      {user.requested_role ? (
        <div
          className="mt-3 flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2"
          data-testid="role-request"
        >
          <span className="text-sm text-amber-200">
            {roleLabel(user.requested_role)} talebi onay bekliyor
          </span>
          <div className="ml-auto flex gap-2">
            <button
              type="button"
              disabled={busy || locked}
              onClick={() =>
                void run(() => decideRoleRequest(user.id, "approve"), `${user.username}: SOC talebi onaylandı.`)
              }
              className="min-h-9 rounded-md bg-accent px-3 text-xs font-medium text-white disabled:opacity-50"
            >
              Onayla
            </button>
            <button
              type="button"
              disabled={busy || locked}
              onClick={() =>
                void run(() => decideRoleRequest(user.id, "reject"), `${user.username}: SOC talebi reddedildi.`)
              }
              className="min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200 disabled:opacity-50"
            >
              Reddet
            </button>
          </div>
        </div>
      ) : null}

      <div className="mt-3 flex flex-wrap items-end gap-2">
        <label className="flex flex-col gap-1 text-xs text-slate-400" htmlFor={`role-${user.id}`}>
          Rol
          <select
            id={`role-${user.id}`}
            value={role}
            disabled={busy || locked}
            onChange={(e) => setRole(e.target.value as AssignableRole)}
            className="min-h-9 rounded-md border border-surface-border bg-surface px-2 text-sm text-slate-200 disabled:opacity-50"
          >
            {roleOptions.map((r) => (
              <option key={r} value={r}>
                {roleLabel(r)}
              </option>
            ))}
            {!roleOptions.includes(role) ? <option value={role}>{roleLabel(role)}</option> : null}
          </select>
        </label>
        <button
          type="button"
          disabled={busy || locked || role === user.role}
          onClick={() =>
            void run(() => setUserRole(user.id, role), `${user.username}: rol ${roleLabel(role)} olarak güncellendi.`)
          }
          className="min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200 hover:border-accent/50 disabled:opacity-50"
        >
          Rolü kaydet
        </button>
        <button
          type="button"
          disabled={busy || locked}
          onClick={() =>
            void run(
              () => setUserActive(user.id, !user.is_active),
              `${user.username}: hesap ${user.is_active ? "pasifleştirildi" : "etkinleştirildi"}.`,
            )
          }
          className="ml-auto min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200 hover:border-accent/50 disabled:opacity-50"
        >
          {user.is_active ? "Hesabı pasifleştir" : "Hesabı etkinleştir"}
        </button>
      </div>

      {locked ? (
        <p className="mt-2 text-xs text-slate-500">
          {isSelf
            ? "Kendi hesabınızı buradan değiştiremezsiniz."
            : "Yönetici hesaplarını yalnızca başlangıç yöneticisi değiştirebilir."}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="mt-2 text-xs text-red-300">
          {error}
        </p>
      ) : null}
    </li>
  );
}

export function AdminUsersPage() {
  const { status, user } = useAuth();
  const [state, setState] = useState<ListState>({ kind: "loading" });
  const [notice, setNotice] = useState<string | null>(null);

  const isAdmin = config.authMode === "jwt" && status === "authenticated" && user?.role === "admin";

  const load = useCallback(async (signal?: AbortSignal) => {
    setState({ kind: "loading" });
    try {
      const users = await listAdminUsers(signal);
      if (!signal?.aborted) setState({ kind: "ready", users });
    } catch (err) {
      if (!signal?.aborted) setState({ kind: "error", message: describeError(err) });
    }
  }, []);

  useEffect(() => {
    if (!isAdmin) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [isAdmin, load]);

  const users = state.kind === "ready" ? state.users : [];
  const sorted = useMemo(
    () => [...users].sort((a, b) => Number(!!b.requested_role) - Number(!!a.requested_role) || a.id - b.id),
    [users],
  );
  const pending = users.filter((u) => u.requested_role).length;

  function handleUpdated(updated: AdminUser, message: string) {
    setState((prev) =>
      prev.kind === "ready"
        ? { kind: "ready", users: prev.users.map((u) => (u.id === updated.id ? updated : u)) }
        : prev,
    );
    setNotice(message);
  }

  if (!isAdmin || !user) {
    return (
      <div className="space-y-4">
        <h1 className="text-xl font-bold text-slate-100">Kullanıcılar</h1>
        <EmptyState
          title="Bu sayfa yalnızca Yönetici rolüne açıktır."
          description={
            config.authMode !== "jwt"
              ? "Kullanıcı yönetimi JWT oturumu gerektirir."
              : "SOC Ekip Üyesi taleplerini ve rolleri yöneticiler yönetir."
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Kullanıcılar</h1>
        <p className="mt-1 text-sm text-slate-400">
          Kayıtlı hesaplar, roller ve SOC Ekip Üyesi talepleri. Kayıtla gelen her hesap Normal
          Kullanıcı olarak açılır; SOC rolü yalnızca onayınızla verilir.
        </p>
      </div>

      <p aria-live="polite" className="text-sm text-emerald-300" data-testid="admin-users-notice">
        {notice ?? ""}
      </p>

      {state.kind === "loading" ? <LoadingState label="Kullanıcılar yükleniyor…" /> : null}
      {state.kind === "error" ? <ErrorState message={state.message} onRetry={() => void load()} /> : null}
      {state.kind === "ready" ? (
        sorted.length === 0 ? (
          <EmptyState title="Henüz kayıtlı hesap yok." />
        ) : (
          <>
            <p className="text-sm text-slate-300" data-testid="admin-users-summary">
              {sorted.length} hesap · {pending} bekleyen SOC talebi
            </p>
            <ul className="space-y-3">
              {sorted.map((u) => (
                <UserRow key={u.id} user={u} actor={user} onUpdated={handleUpdated} />
              ))}
            </ul>
          </>
        )
      ) : null}
    </div>
  );
}
