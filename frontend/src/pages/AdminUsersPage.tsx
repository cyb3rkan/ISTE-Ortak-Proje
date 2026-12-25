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
 *  - Hesap silme bir onay penceresinden sonra gönderilir (geri alınamaz).
 *  - Yönetici MFA'sı zorunluysa ve oturum MFA'dan geçmediyse backend
 *    `mfa-required` döner; sayfa kurulum sayfasına yönlendiren bir uyarı gösterir.
 *  - Denetim kaydı istenince yüklenir (sayfalı, en yeni önce).
 */

import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { Link } from "react-router";

import {
  decideRoleRequest,
  deleteUser,
  listAdminUsers,
  listAudit,
  setUserActive,
  setUserRole,
} from "@/auth/adminUsersApi";
import type { AdminUser, AssignableRole, AuditPage, AuthUser } from "@/auth/authTypes";
import { isMfaRequired } from "@/auth/mfaApi";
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
  | { kind: "mfa-required" }
  | { kind: "error"; message: string }
  | { kind: "ready"; users: AdminUser[] };

const AUDIT_PAGE_SIZE = 20;

const AUDIT_ACTIONS: Readonly<Record<string, string>> = {
  role: "Rol",
  "role-request": "SOC talebi",
  "role-request-submitted": "SOC talebi gönderildi",
  "provider-key-duplicate": "Başka hesaptaki API key denemesi",
  status: "Durum",
  delete: "Silme",
  "mfa-enable": "MFA açıldı",
  "mfa-disable": "MFA kapatıldı",
  "mfa-throttled": "MFA deneme sınırı",
};

function MfaRequiredNotice() {
  return (
    <div
      data-testid="admin-mfa-required"
      className="rounded-md border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-sm text-amber-200"
    >
      <p>
        Yönetici işlemleri iki aşamalı doğrulama gerektirir. Kurduktan sonra çıkış yapıp
        yeniden giriş yapın.
      </p>
      <Link to="/settings/mfa" className="mt-2 inline-block font-medium text-accent hover:underline">
        İki aşamalı doğrulamayı kur
      </Link>
    </div>
  );
}

interface ConfirmDialogProps {
  username: string;
  busy: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

function ConfirmDeleteDialog({ username, busy, onConfirm, onCancel }: ConfirmDialogProps) {
  const titleId = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    cancelRef.current?.focus();
    function onKey(event: KeyboardEvent) {
      if (event.key === "Escape") onCancel();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onCancel]);
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="glass-strong w-full max-w-sm p-5"
      >
        <h2 id={titleId} className="font-semibold text-slate-100">
          {username} hesabı silinsin mi?
        </h2>
        <p className="mt-2 text-sm text-slate-300">
          Hesap, kayıtlı API anahtarları ve iki aşamalı doğrulama bilgileri kalıcı olarak
          silinir; oturumları sona erer. Kullanıcı adı 24 saat boyunca yeniden alınamaz. Bu
          işlem geri alınamaz.
        </p>
        <div className="mt-4 flex justify-end gap-2">
          <button
            ref={cancelRef}
            type="button"
            onClick={onCancel}
            className="min-h-9 rounded-md border border-surface-border px-3 text-sm text-slate-200"
          >
            Vazgeç
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            className="min-h-9 rounded-md bg-red-600 px-3 text-sm font-medium text-white disabled:opacity-50"
          >
            Kalıcı olarak sil
          </button>
        </div>
      </div>
    </div>
  );
}

type AuditState =
  | { kind: "closed" }
  | { kind: "loading"; offset: number }
  | { kind: "error"; message: string; offset: number }
  | { kind: "ready"; page: AuditPage };

function AuditLog() {
  const [state, setState] = useState<AuditState>({ kind: "closed" });

  const load = useCallback(async (offset: number) => {
    setState({ kind: "loading", offset });
    try {
      setState({ kind: "ready", page: await listAudit(AUDIT_PAGE_SIZE, offset) });
    } catch (err) {
      setState({
        kind: "error",
        offset,
        message: isMfaRequired(err)
          ? "Denetim kaydı için iki aşamalı doğrulamayla giriş yapın."
          : describeError(err),
      });
    }
  }, []);

  if (state.kind === "closed") {
    return (
      <button
        type="button"
        onClick={() => void load(0)}
        className="min-h-9 rounded-md border border-surface-border px-3 text-sm text-slate-200 hover:border-accent/50"
      >
        Denetim kaydını göster
      </button>
    );
  }

  const page = state.kind === "ready" ? state.page : null;
  const offset = state.kind === "ready" ? state.page.offset : state.offset;
  return (
    <section aria-labelledby="audit-heading" data-testid="audit-log" className="space-y-3">
      <h2 id="audit-heading" className="text-lg font-semibold text-slate-100">
        Denetim kaydı
      </h2>
      {state.kind === "loading" ? <LoadingState label="Denetim kaydı yükleniyor…" /> : null}
      {state.kind === "error" ? (
        <ErrorState message={state.message} onRetry={() => void load(offset)} />
      ) : null}
      {page ? (
        page.entries.length === 0 ? (
          <EmptyState title="Henüz kayıt yok." />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm text-slate-300">
                <thead className="text-xs text-slate-400">
                  <tr>
                    <th scope="col" className="py-1 pr-3">Zaman</th>
                    <th scope="col" className="py-1 pr-3">Yapan</th>
                    <th scope="col" className="py-1 pr-3">İşlem</th>
                    <th scope="col" className="py-1 pr-3">Hedef</th>
                    <th scope="col" className="py-1">Ayrıntı</th>
                  </tr>
                </thead>
                <tbody>
                  {page.entries.map((e) => (
                    <tr key={e.id} className="border-t border-surface-border">
                      <td className="whitespace-nowrap py-1 pr-3">{formatDate(e.at)}</td>
                      <td className="break-all py-1 pr-3">{e.actor}</td>
                      <td className="py-1 pr-3">{AUDIT_ACTIONS[e.action] ?? e.action}</td>
                      <td className="py-1 pr-3">{e.target_id === null ? "—" : `#${e.target_id}`}</td>
                      <td className="break-all py-1 font-mono text-xs">{e.detail ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex items-center gap-2 text-sm">
              <button
                type="button"
                disabled={page.offset === 0}
                onClick={() => void load(Math.max(0, page.offset - AUDIT_PAGE_SIZE))}
                className="min-h-9 rounded-md border border-surface-border px-3 text-slate-200 disabled:opacity-50"
              >
                Önceki
              </button>
              <span className="text-slate-400">
                {`${page.offset + 1}–${Math.min(page.offset + page.limit, page.total)} / ${page.total}`}
              </span>
              <button
                type="button"
                disabled={page.offset + page.limit >= page.total}
                onClick={() => void load(page.offset + AUDIT_PAGE_SIZE)}
                className="min-h-9 rounded-md border border-surface-border px-3 text-slate-200 disabled:opacity-50"
              >
                Sonraki
              </button>
            </div>
          </>
        )
      ) : null}
    </section>
  );
}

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
  onDeleted: (user: AdminUser) => void;
}

function UserRow({ user, actor, onUpdated, onDeleted }: UserRowProps) {
  const [role, setRole] = useState<AssignableRole>(
    (ASSIGNABLE_ROLES as readonly string[]).includes(user.role) ? (user.role as AssignableRole) : "user",
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [confirmDeactivate, setConfirmDeactivate] = useState(false);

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

  async function confirmDelete() {
    setBusy(true);
    setError(null);
    try {
      await deleteUser(user.id);
      setConfirming(false);
      onDeleted(user);
    } catch (err) {
      setConfirming(false);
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
              className="min-h-9 rounded-xl px-3 text-xs font-medium disabled:opacity-50 bg-[linear-gradient(135deg,#6366f1,#4f46e5)] text-white shadow-[0_6px_20px_rgb(79_70_229/0.3)] hover:brightness-110 transition"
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
        {confirmDeactivate ? (
          <span className="ml-auto flex flex-wrap items-center gap-2" data-testid="admin-deactivate-confirm">
            <span className="text-xs text-slate-300">
              {user.username} pasifleştirilsin mi? Açık oturumları kapanır.
            </span>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setConfirmDeactivate(false);
                void run(() => setUserActive(user.id, false), `${user.username}: hesap pasifleştirildi.`);
              }}
              className="min-h-9 rounded-md border border-risk-medium/50 px-3 text-xs text-risk-medium disabled:opacity-50"
            >
              Evet, pasifleştir
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => setConfirmDeactivate(false)}
              className="min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200"
            >
              Vazgeç
            </button>
          </span>
        ) : (
          <button
            type="button"
            disabled={busy || locked}
            onClick={() =>
              user.is_active
                ? setConfirmDeactivate(true)
                : void run(() => setUserActive(user.id, true), `${user.username}: hesap etkinleştirildi.`)
            }
            className="ml-auto min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200 hover:border-accent/50 disabled:opacity-50"
          >
            {user.is_active ? "Hesabı pasifleştir" : "Hesabı etkinleştir"}
          </button>
        )}
        <button
          type="button"
          disabled={busy || locked}
          onClick={() => setConfirming(true)}
          className="min-h-9 rounded-md border border-red-500/40 px-3 text-xs text-red-300 hover:bg-red-500/10 disabled:opacity-50"
        >
          Hesabı sil
        </button>
      </div>
      {confirming ? (
        <ConfirmDeleteDialog
          username={user.username}
          busy={busy}
          onConfirm={() => void confirmDelete()}
          onCancel={() => setConfirming(false)}
        />
      ) : null}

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

type StatusFilter = "all" | "active" | "inactive" | "pending" | "unverified";

const STATUS_FILTERS: ReadonlyArray<{ value: StatusFilter; label: string }> = [
  { value: "all", label: "Tümü" },
  { value: "pending", label: "Bekleyen SOC talebi" },
  { value: "active", label: "Etkin" },
  { value: "inactive", label: "Pasif" },
  { value: "unverified", label: "E-postası doğrulanmamış" },
];

function matchesFilter(u: AdminUser, query: string, filter: StatusFilter): boolean {
  const q = query.trim().toLocaleLowerCase("tr-TR");
  if (q && !`${u.username} ${u.email}`.toLocaleLowerCase("tr-TR").includes(q)) return false;
  switch (filter) {
    case "pending":
      return !!u.requested_role;
    case "active":
      return u.is_active;
    case "inactive":
      return !u.is_active;
    case "unverified":
      return !u.email_verified;
    default:
      return true;
  }
}

export function AdminUsersPage() {
  const { status, user } = useAuth();
  const [state, setState] = useState<ListState>({ kind: "loading" });
  const [notice, setNotice] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");

  const isAdmin = config.authMode === "jwt" && status === "authenticated" && user?.role === "admin";

  const load = useCallback(async (signal?: AbortSignal) => {
    setState({ kind: "loading" });
    try {
      const users = await listAdminUsers(signal);
      if (!signal?.aborted) setState({ kind: "ready", users });
    } catch (err) {
      if (signal?.aborted) return;
      setState(isMfaRequired(err) ? { kind: "mfa-required" } : { kind: "error", message: describeError(err) });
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
  const visible = useMemo(
    () => sorted.filter((u) => matchesFilter(u, query, statusFilter)),
    [sorted, query, statusFilter],
  );

  function handleUpdated(updated: AdminUser, message: string) {
    setState((prev) =>
      prev.kind === "ready"
        ? { kind: "ready", users: prev.users.map((u) => (u.id === updated.id ? updated : u)) }
        : prev,
    );
    setNotice(message);
  }

  function handleDeleted(deleted: AdminUser) {
    setState((prev) =>
      prev.kind === "ready"
        ? { kind: "ready", users: prev.users.filter((u) => u.id !== deleted.id) }
        : prev,
    );
    setNotice(`${deleted.username}: hesap silindi.`);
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
      {state.kind === "mfa-required" ? <MfaRequiredNotice /> : null}
      {state.kind === "error" ? <ErrorState message={state.message} onRetry={() => void load()} /> : null}
      {state.kind === "ready" ? (
        sorted.length === 0 ? (
          <EmptyState title="Henüz kayıtlı hesap yok." />
        ) : (
          <>
            <p className="text-sm text-slate-300" data-testid="admin-users-summary">
              {sorted.length} hesap · {pending} bekleyen SOC talebi
            </p>
            <div className="flex flex-wrap items-end gap-3" role="search" aria-label="Kullanıcı ara ve filtrele">
              <label className="flex min-w-0 flex-1 flex-col gap-1 text-xs text-slate-400">
                Ara (kullanıcı adı veya e-posta)
                <input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  maxLength={254}
                  data-testid="admin-users-search"
                  className="min-h-9 rounded-md border border-surface-border bg-surface px-2 text-sm text-slate-200"
                />
              </label>
              <label className="flex flex-col gap-1 text-xs text-slate-400">
                Durum
                <select
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as StatusFilter)}
                  data-testid="admin-users-filter"
                  className="min-h-9 rounded-md border border-surface-border bg-surface px-2 text-sm text-slate-200"
                >
                  {STATUS_FILTERS.map((f) => (
                    <option key={f.value} value={f.value}>{f.label}</option>
                  ))}
                </select>
              </label>
            </div>
            {visible.length !== sorted.length ? (
              <p aria-live="polite" className="text-xs text-slate-400" data-testid="admin-users-filtered">
                {visible.length} / {sorted.length} hesap gösteriliyor
              </p>
            ) : null}
            {visible.length === 0 ? (
              <EmptyState title="Aramaya uyan hesap yok." description="Arama metnini veya durum filtresini değiştirin." />
            ) : null}
            <ul className="space-y-3">
              {visible.map((u) => (
                <UserRow
                  key={u.id}
                  user={u}
                  actor={user}
                  onUpdated={handleUpdated}
                  onDeleted={handleDeleted}
                />
              ))}
            </ul>
          </>
        )
      ) : null}
      {state.kind === "ready" ? <AuditLog /> : null}
    </div>
  );
}
