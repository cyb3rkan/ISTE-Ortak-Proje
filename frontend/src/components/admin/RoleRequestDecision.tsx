/**
 * SOC talebi kararı: Onayla / Reddet → kısa onay → istek. İstek sürerken
 * düğmeler kilitlenir; hata olursa satır eski haline döner ve hata gösterilir.
 * Sonuç yalnızca backend yanıtından yansıtılır.
 */
import { useState } from "react";

import { decideRoleRequest } from "@/auth/adminUsersApi";
import type { AdminUser } from "@/auth/authTypes";
import { roleLabel } from "@/auth/roleLabels";
import { describeError } from "@/lib/api";

import { BTN, BTN_PRIMARY } from "./adminShared";

type Decision = "approve" | "reject";

interface Props {
  user: AdminUser;
  locked: boolean;
  onUpdated: (user: AdminUser, message: string) => void;
  /** Stretch the buttons across the row (detail panel). */
  stretch?: boolean;
}

export function RoleRequestDecision({ user, locked, onUpdated, stretch = false }: Props) {
  const [confirming, setConfirming] = useState<Decision | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const grow = stretch ? "flex-1" : "";

  async function send(decision: Decision) {
    setBusy(true);
    setError(null);
    try {
      const updated = await decideRoleRequest(user.id, decision);
      setConfirming(null);
      onUpdated(updated, `${user.username}: SOC talebi ${decision === "approve" ? "onaylandı" : "reddedildi"}.`);
    } catch (err) {
      setError(describeError(err));
      setConfirming(null);
    } finally {
      setBusy(false);
    }
  }

  if (confirming) {
    const approve = confirming === "approve";
    return (
      <div className="flex flex-wrap items-center gap-2" aria-busy={busy}>
        <span className="text-sm text-slate-200">
          {approve
            ? `${user.username} ${roleLabel(user.requested_role ?? "analyst")} olsun mu?`
            : `${user.username} talebi reddedilsin mi?`}
        </span>
        <div className={`flex gap-2 ${stretch ? "w-full" : "ml-auto"}`}>
          <button type="button" disabled={busy} onClick={() => setConfirming(null)} className={`${BTN} ${grow}`}>
            Vazgeç
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void send(confirming)}
            className={`${approve ? BTN_PRIMARY : BTN} ${grow}`}
          >
            {approve ? "Evet, onayla" : "Evet, reddet"}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <div className={`flex gap-2 ${stretch ? "" : "justify-end"}`}>
        <button type="button" disabled={locked} onClick={() => setConfirming("reject")} className={`${BTN} ${grow}`}>
          Reddet
        </button>
        <button type="button" disabled={locked} onClick={() => setConfirming("approve")} className={`${BTN_PRIMARY} ${grow}`}>
          Onayla
        </button>
      </div>
      {error ? (
        <p role="alert" className="text-xs text-red-300">
          {error}
        </p>
      ) : null}
    </div>
  );
}
