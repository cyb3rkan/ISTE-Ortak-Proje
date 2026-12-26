/**
 * Genel bakış: hesap sayaçları (kullanıcı listesinden hesaplanır), onay
 * bekleyen SOC talepleri ve denetim kaydının son altı satırı. Her bölümün
 * kendi yükleniyor / boş / hata durumu vardır.
 */
import type { AdminUser, AuthUser } from "@/auth/authTypes";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";

import { AuditEntryList } from "./AuditEntryList";
import { RoleRequestDecision } from "./RoleRequestDecision";
import { Avatar, BTN, accessRules } from "./adminShared";
import type { StatusFilter } from "./userFilters";
import { useAuditPage } from "./useAuditPage";

const RECENT_QUERY = { limit: 6, offset: 0 } as const;

interface TileProps {
  label: string;
  value: number;
  hint: string;
  dot?: string;
  attention?: boolean;
  onClick: () => void;
}

function Tile({ label, value, hint, dot, attention = false, onClick }: TileProps) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`glass rounded-2xl p-4 text-left transition hover:border-accent/40 focus-visible:outline-2 focus-visible:outline-accent ${
        attention && value > 0 ? "border-amber-400/40 bg-[linear-gradient(180deg,rgb(250_204_21/0.09),rgb(20_20_44/0.2))]" : ""
      }`}
    >
      <span className="flex items-center gap-1.5 text-xs text-slate-400">
        {dot ? <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${dot}`} /> : null}
        {label}
      </span>
      <span className="mt-1 block text-3xl font-bold tabular-nums text-slate-100"> {value} </span>
      <span className="block text-xs text-slate-300">{hint}</span>
    </button>
  );
}

interface Props {
  users: readonly AdminUser[];
  actor: AuthUser;
  onUpdated: (user: AdminUser, message: string) => void;
  onShowUsers: (status: StatusFilter) => void;
  onShowAudit: () => void;
}

export function OverviewTab({ users, actor, onUpdated, onShowUsers, onShowAudit }: Props) {
  const pending = users.filter((u) => u.requested_role).sort((a, b) => a.id - b.id);
  const inactive = users.filter((u) => !u.is_active).length;
  const unverified = users.filter((u) => !u.email_verified).length;
  const byRole = (role: string) => users.filter((u) => u.role === role).length;
  const recent = useAuditPage(RECENT_QUERY);

  return (
    <div className="space-y-4">
      <div data-testid="admin-tiles" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Tile
          label="Bekleyen SOC talebi"
          value={pending.length}
          hint={pending.length ? "Onayınızı bekliyor →" : "Bekleyen yok"}
          dot="bg-risk-medium"
          attention
          onClick={() => onShowUsers("pending")}
        />
        <Tile
          label="Toplam hesap"
          value={users.length}
          hint={`${byRole("user")} normal · ${byRole("analyst")} SOC · ${byRole("admin")} yönetici`}
          onClick={() => onShowUsers("all")}
        />
        <Tile label="Pasif hesap" value={inactive} hint="Giriş yapamıyor" dot="bg-risk-unknown" onClick={() => onShowUsers("inactive")} />
        <Tile
          label="E-postası doğrulanmamış"
          value={unverified}
          hint="Giriş yapamıyor"
          dot="bg-risk-high"
          onClick={() => onShowUsers("unverified")}
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-[1.25fr_1fr]">
        <section aria-labelledby="queue-heading" data-testid="admin-request-queue" className="glass rounded-2xl p-5">
          <h2 id="queue-heading" className="font-semibold text-slate-100">Onay bekleyen SOC talepleri</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Onaylanınca hesap SOC Ekip Üyesi olur ve teknik SOC raporunu görür.
          </p>
          {pending.length === 0 ? (
            <div className="mt-4">
              <EmptyState title="Onay bekleyen talep yok." />
            </div>
          ) : (
            <ul className="mt-2 divide-y divide-surface-border">
              {pending.map((u) => (
                <li key={u.id} className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:gap-3">
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    <Avatar username={u.username} />
                    <div className="min-w-0">
                      <p className="wrap-anywhere font-medium text-slate-100">{u.username}</p>
                      <p className="truncate text-xs text-slate-400">
                        {u.email} ·{" "}
                        {u.email_verified ? "e-posta doğrulandı" : <span className="text-amber-200">e-posta doğrulanmadı</span>}
                      </p>
                    </div>
                  </div>
                  <RoleRequestDecision user={u} locked={accessRules(u, actor).locked} onUpdated={onUpdated} />
                </li>
              ))}
            </ul>
          )}
        </section>

        <section aria-labelledby="recent-heading" data-testid="admin-recent" className="glass rounded-2xl p-5">
          <div className="flex items-baseline justify-between gap-2">
            <h2 id="recent-heading" className="font-semibold text-slate-100">Son hareketler</h2>
            <button type="button" onClick={onShowAudit} className={`${BTN} min-h-8 px-2 text-xs`}>
              Tümü →
            </button>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">Denetim kaydının son altı satırı.</p>
          <div className="mt-2">
            {recent.state.kind === "loading" || recent.state.kind === "idle" ? (
              <LoadingState label="Son hareketler yükleniyor…" />
            ) : recent.state.kind === "error" ? (
              <ErrorState message={recent.state.message} onRetry={recent.reload} />
            ) : recent.state.page.entries.length === 0 ? (
              <EmptyState title="Henüz kayıt yok." />
            ) : (
              <AuditEntryList entries={recent.state.page.entries} />
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
