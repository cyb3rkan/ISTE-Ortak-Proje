/**
 * Denetim kaydının kısa liste görünümü (Genel bakış "Son hareketler" ve
 * hesap panelindeki "Bu hesabın hareketleri"). Tam tablo AuditTab'dadır.
 */
import type { AuditEntry } from "@/auth/authTypes";
import { formatAgo } from "@/components/cache/refreshWindow";
import { auditActionLabel, auditTargetLabel, isSecurityAction } from "@/lib/adminAudit";

import { AuditDetail, Pill, SecurityMark } from "./adminShared";

export function ago(iso: string, now: number = Date.now()): string {
  const at = Date.parse(iso);
  if (Number.isNaN(at)) return iso;
  const days = Math.floor((now - at) / 86_400_000);
  return days >= 1 ? `${days} gün önce` : formatAgo(at, now);
}

interface Props {
  entries: readonly AuditEntry[];
  /** When set, each row says whether this account did it or had it done to it. */
  accountId?: number;
}

export function AuditEntryList({ entries, accountId }: Props) {
  return (
    <ul className="divide-y divide-surface-border">
      {entries.map((e) => {
        const security = isSecurityAction(e.action);
        const byAccount = accountId !== undefined && e.actor_account_id === accountId;
        return (
          <li
            key={e.id}
            data-testid="audit-entry"
            className={`flex items-start gap-3 py-2.5 text-sm ${security ? "border-l-2 border-l-orange-400 pl-2.5" : ""}`}
          >
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-medium text-slate-100">{auditActionLabel(e.action)}</span>
                {security ? <SecurityMark /> : null}
                {accountId !== undefined ? (
                  <Pill tone={byAccount ? "analyst" : "neutral"}>{byAccount ? "Yaptığı" : "Ona yapılan"}</Pill>
                ) : null}
              </div>
              <p className="mt-0.5 wrap-anywhere text-xs text-slate-400">
                {e.actor}
                {e.target_id !== null ? ` → ${auditTargetLabel(e)}` : ""}
                {e.detail?.trim() ? <> · <AuditDetail action={e.action} detail={e.detail} /></> : null}
              </p>
            </div>
            <time dateTime={e.at} className="whitespace-nowrap text-xs text-slate-500">
              {ago(e.at)}
            </time>
          </li>
        );
      })}
    </ul>
  );
}
