/**
 * Hesap paneli · Yönetici görevi (yalnızca Sistem Yöneticisi): bir hesabı
 * Yönetici yapma ve görevden alma. İkisi de satır içi onay ister; vazgeçince
 * odak düğmeye döner. İstek ve hata gösterimi panelindir.
 */
import { useEffect, useRef, useState } from "react";

import type { AdminUser } from "@/auth/authTypes";
import { roleLabel } from "@/auth/roleLabels";

import { ConfirmBox } from "./ConfirmBox";
import { RolePicker } from "./RolePicker";
import { ACCOUNT_ROLES, BTN, type AccountRole } from "./adminShared";

/** The confirmation replaces its button: give the focus back after "Vazgeç". */
function useConfirm() {
  const [confirming, setConfirming] = useState(false);
  const button = useRef<HTMLButtonElement>(null);
  const cancelled = useRef(false);
  useEffect(() => {
    if (confirming || !cancelled.current) return;
    cancelled.current = false;
    button.current?.focus();
  }, [confirming]);
  return {
    confirming,
    button,
    ask: () => setConfirming(true),
    cancel: () => {
      cancelled.current = true;
      setConfirming(false);
    },
    close: () => setConfirming(false),
  };
}

interface PromoteProps {
  user: AdminUser;
  busy: boolean;
  onPromote: () => void;
}

export function PromoteAction({ user, busy, onPromote }: PromoteProps) {
  const { confirming, button, ask, cancel, close } = useConfirm();
  if (confirming) {
    return (
      <ConfirmBox
        testId="admin-promote-confirm"
        question={`${user.username} Yönetici yapılsın mı?`}
        confirmLabel="Evet, Yönetici yap"
        onCancel={cancel}
        onConfirm={() => {
          close();
          onPromote();
        }}
      >
        <ul className="list-disc space-y-1 pl-5 text-sm text-amber-200">
          <li>Bu hesap artık analiz yapamaz.</li>
          <li>
            Yönetici işlemleri için iki aşamalı doğrulama (MFA) kurması gerekir
            {user.mfa_enabled ? "; bu hesapta zaten açık." : "."}
          </li>
        </ul>
      </ConfirmBox>
    );
  }
  return (
    <div className="flex items-center justify-between gap-3">
      <p className="text-xs text-slate-400">Kullanıcı hesaplarını, SOC taleplerini ve duyuruları yönetir.</p>
      <button ref={button} type="button" disabled={busy} onClick={ask} className={`${BTN} shrink-0`}>
        Yönetici yap
      </button>
    </div>
  );
}

interface DemoteProps {
  user: AdminUser;
  busy: boolean;
  onDemote: (role: AccountRole) => void;
}

export function DemoteAction({ user, busy, onDemote }: DemoteProps) {
  const { confirming, button, ask, cancel, close } = useConfirm();
  const [role, setRole] = useState<AccountRole>("user");
  if (confirming) {
    return (
      <ConfirmBox
        testId="admin-demote-confirm"
        question={`${user.username} görevden alınsın mı? Yönetici işlemlerini yapamaz; rolü ${roleLabel(role)} olur.`}
        confirmLabel="Evet, görevden al"
        onCancel={cancel}
        onConfirm={() => {
          close();
          onDemote(role);
        }}
      />
    );
  }
  return (
    <div className="space-y-2">
      <RolePicker label="Görevden alınınca rolü" name={`demote-${user.id}`} roles={ACCOUNT_ROLES} value={role} disabled={busy} onChange={setRole} />
      <button ref={button} type="button" disabled={busy} onClick={ask} className={`${BTN} w-full`}>
        Görevden al
      </button>
    </div>
  );
}
