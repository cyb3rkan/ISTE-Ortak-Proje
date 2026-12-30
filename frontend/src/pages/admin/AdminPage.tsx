/**
 * Yönetici sayfalarının ortak iskeleti: sayfa başlığı ve oturumun seviyesi,
 * hesap listesinin yüklenmesi, son işlemin sonucu.
 *
 * Yönetici MFA'sı zorunluysa ve oturum MFA'dan geçmediyse backend
 * `mfa-required` döner; sayfa kurulum sayfasına yönlendiren bir uyarı gösterir.
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";

import { sessionRoleLabel } from "@/auth/adminLevel";
import { describeAdminError, listAdminUsers } from "@/auth/adminUsersApi";
import type { AdminUser, AuthUser } from "@/auth/authTypes";
import { isMfaRequired } from "@/auth/mfaApi";
import { useAuth } from "@/auth/useAuth";
import { MfaRequiredNotice } from "@/components/admin/adminShared";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";

export function AdminHeader({ title }: { title: string }) {
  const { user } = useAuth();
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h1 className="text-2xl font-bold text-slate-100">{title}</h1>
      {user ? (
        <span data-testid="admin-level" className="panel-role rounded-full px-3 py-1 text-xs font-medium">
          {sessionRoleLabel(user)}
        </span>
      ) : null}
    </div>
  );
}

type ListState =
  | { kind: "loading" }
  | { kind: "mfa-required" }
  | { kind: "error"; message: string }
  | { kind: "ready"; users: AdminUser[] };

export interface AdminPageContext {
  users: readonly AdminUser[];
  actor: AuthUser;
  onUpdated: (user: AdminUser, message?: string) => void;
  onDeleted: (user: AdminUser) => void;
  /** Moves the focus to the result: the account that had it has left the page. */
  focusNotice: () => void;
}

export function AdminPage({ title, children }: { title: string; children: (context: AdminPageContext) => ReactNode }) {
  const { user } = useAuth();
  const [state, setState] = useState<ListState>({ kind: "loading" });
  const [notice, setNotice] = useState<string | null>(null);
  const noticeRef = useRef<HTMLParagraphElement>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setState({ kind: "loading" });
    try {
      const users = await listAdminUsers(signal);
      if (!signal?.aborted) setState({ kind: "ready", users });
    } catch (err) {
      if (signal?.aborted) return;
      setState(isMfaRequired(err) ? { kind: "mfa-required" } : { kind: "error", message: describeAdminError(err) });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const onUpdated = useCallback((updated: AdminUser, message?: string) => {
    setState((prev) =>
      prev.kind === "ready" ? { kind: "ready", users: prev.users.map((u) => (u.id === updated.id ? updated : u)) } : prev,
    );
    setNotice(message ?? null);
  }, []);

  const focusNotice = useCallback(() => noticeRef.current?.focus(), []);

  const onDeleted = useCallback((deleted: AdminUser) => {
    setState((prev) => (prev.kind === "ready" ? { kind: "ready", users: prev.users.filter((u) => u.id !== deleted.id) } : prev));
    setNotice(`${deleted.username}: hesap silindi.`);
  }, []);

  if (!user) return null;
  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <AdminHeader title={title} />
      <p
        ref={noticeRef}
        tabIndex={-1}
        aria-live="polite"
        className={notice ? "text-sm text-emerald-300 outline-none" : "sr-only"}
        data-testid="admin-users-notice"
      >
        {notice ?? ""}
      </p>
      {state.kind === "loading" ? <LoadingState label="Hesaplar yükleniyor…" /> : null}
      {state.kind === "mfa-required" ? <MfaRequiredNotice /> : null}
      {state.kind === "error" ? <ErrorState message={state.message} onRetry={() => void load()} /> : null}
      {state.kind === "ready" ? children({ users: state.users, actor: user, onUpdated, onDeleted, focusNotice }) : null}
    </div>
  );
}
