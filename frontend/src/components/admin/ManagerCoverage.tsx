/**
 * Warns the system administrator when nobody can decide SOC requests or write
 * announcements: only an active manager can, and with MFA when the server
 * requires it. The system administrator cannot do either.
 */
import { useEffect, useState } from "react";
import { Link } from "react-router";

import { getSystemStatus } from "@/auth/adminSystemApi";
import { listAdminUsers } from "@/auth/adminUsersApi";
import type { AdminUser } from "@/auth/authTypes";

const BOX = "rounded-xl border border-amber-500/35 bg-amber-500/5 px-4 py-3 text-sm text-amber-200";

export function ManagerMissingWarning({ users, mfaRequired }: { users: readonly AdminUser[]; mfaRequired: boolean }) {
  const active = users.filter((u) => u.role === "admin" && u.is_active);
  // An older server does not report MFA: nothing can be said about it then.
  const ready = active.some((u) => !mfaRequired || u.mfa_enabled !== false);
  if (ready) return null;
  return (
    <div role="note" data-testid="manager-missing" className={BOX}>
      <p className="font-semibold">
        {active.length === 0 ? "Etkin bir Yönetici yok." : "MFA'sı açık etkin bir Yönetici yok."}{" "}
        SOC talepleri ve duyurular bekler.
      </p>
      <p className="mt-1">
        {active.length === 0 ? (
          <>
            <Link to="/admin/accounts" className="font-medium underline underline-offset-2">Hesaplar</Link> sayfasından
            bir hesabı Yönetici yapın ya da{" "}
            <Link to="/admin/managers" className="font-medium underline underline-offset-2">Yöneticiler</Link> sayfasından
            pasif bir hesabı etkinleştirin.
          </>
        ) : (
          "Bir Yönetici iki aşamalı doğrulamayı (MFA) kurup yeniden giriş yapmalı."
        )}
      </p>
    </div>
  );
}

/** For the home page, which does not show the accounts itself. */
export function ManagerCoverage({ mfaRequired }: { mfaRequired: boolean }) {
  const [users, setUsers] = useState<AdminUser[] | "failed" | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    listAdminUsers(controller.signal).then(
      (list) => {
        if (!controller.signal.aborted) setUsers(list);
      },
      () => {
        if (!controller.signal.aborted) setUsers("failed");
      },
    );
    return () => controller.abort();
  }, []);
  if (users === null) return null;
  if (users === "failed") {
    return (
      <p role="note" className={BOX}>
        Hesap listesi okunamadı; etkin bir Yönetici olup olmadığı bilinmiyor.
      </p>
    );
  }
  return <ManagerMissingWarning users={users} mfaRequired={mfaRequired} />;
}

/** Whether the server requires MFA of administrators; null until known. Unreadable counts as required, the default. */
export function useAdminMfaRequired(): boolean | null {
  const [required, setRequired] = useState<boolean | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    getSystemStatus(controller.signal).then(
      (status) => {
        if (!controller.signal.aborted) setRequired(status.admin_mfa_required);
      },
      () => {
        if (!controller.signal.aborted) setRequired(true);
      },
    );
    return () => controller.abort();
  }, []);
  return required;
}
