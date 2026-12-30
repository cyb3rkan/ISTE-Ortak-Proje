/**
 * Hesap listesi (Kullanıcılar, Yöneticiler, Hesaplar): masaüstünde tablo + sağ panel, telefonda kart +
 * tam ekran panel. Arama, rol/durum filtreleri, sayfa ve açık hesap adreste
 * tutulur; filtre değişince ilk sayfaya dönülür. Panel kapanınca odak,
 * açıldığı satırın düğmesine döner.
 */
import { useEffect, useRef } from "react";

import type { AdminUser, AuthUser } from "@/auth/authTypes";
import { roleLabel } from "@/auth/roleLabels";
import { EmptyState } from "@/components/common/EmptyState";
import { useMediaQuery } from "@/hooks/useMediaQuery";
import type { ParamsUpdater } from "@/hooks/useUrlParams";

import { UserDetailPanel } from "./UserDetailPanel";
import { Avatar, BTN, Pill, accessRules, formatDate, lastLoginLabel, roleTone } from "./adminShared";
import {
  USERS_PAGE_SIZE,
  matchesUser,
  selectedUserFromParams,
  sortUsers,
  userFiltersFromParams,
  userFiltersToParams,
  type FilterOptions,
  type RoleFilter,
  type StatusFilter,
  type UserFilters,
} from "./userFilters";

interface Props {
  users: readonly AdminUser[];
  actor: AuthUser;
  options: FilterOptions;
  params: URLSearchParams;
  setParams: ParamsUpdater;
  onUpdated: (user: AdminUser, message?: string) => void;
  onDeleted: (user: AdminUser) => void;
  onShowAudit: (accountId: number) => void;
}

function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: ReadonlyArray<{ value: T; label: string }>;
  onChange: (value: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="inline-flex max-w-full overflow-x-auto rounded-lg border border-surface-border">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
          className={`min-h-9 shrink-0 whitespace-nowrap border-r border-surface-border px-3 text-xs last:border-r-0 transition ${
            value === o.value ? "bg-accent/20 text-slate-100" : "text-slate-400 hover:text-slate-200"
          }`}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

function StatusPills({ user }: { user: AdminUser }) {
  return (
    <span className="flex flex-wrap gap-1">
      <Pill tone={user.is_active ? "ok" : "off"}>{user.is_active ? "Etkin" : "Pasif"}</Pill>
      {!user.email_verified ? <Pill tone="warn">E-posta doğrulanmadı</Pill> : null}
    </span>
  );
}

function MfaPill({ user }: { user: AdminUser }) {
  if (user.mfa_enabled === undefined) return <span className="text-slate-500">—</span>;
  return <Pill tone={user.mfa_enabled ? "ok" : "neutral"}>{user.mfa_enabled ? "MFA açık" : "MFA kapalı"}</Pill>;
}

function RoleCell({ user, requests }: { user: AdminUser; requests: boolean }) {
  return (
    <span className="flex flex-wrap gap-1">
      <Pill tone={roleTone(user.role)}>{roleLabel(user.role)}</Pill>
      {requests && user.requested_role ? <Pill tone="request">SOC talebi</Pill> : null}
    </span>
  );
}

function OpenButton({ user, actor, onOpen }: { user: AdminUser; actor: AuthUser; onOpen: () => void }) {
  const { isSelf } = accessRules(user, actor);
  return (
    <button
      type="button"
      data-user-open={user.id}
      aria-label={`${user.username} ayrıntılarını aç`}
      onClick={(e) => {
        e.stopPropagation();
        onOpen();
      }}
      className="flex w-full min-w-0 items-center gap-3 rounded-lg text-left outline-none focus-visible:ring-2 focus-visible:ring-accent"
    >
      <Avatar username={user.username} size="sm" />
      <span className="min-w-0">
        <span className="block truncate text-sm text-slate-100">
          {user.username}
          {isSelf ? <span className="ml-1.5 text-xs text-slate-400">(siz)</span> : null}
        </span>
        <span className="block max-w-[16rem] truncate text-xs text-slate-400" title={user.email}>{user.email}</span>
      </span>
    </button>
  );
}

export function UsersTab({ users, actor, options, params, setParams, onUpdated, onDeleted, onShowAudit }: Props) {
  const isDesktop = useMediaQuery("(min-width: 1024px)");
  const filters = userFiltersFromParams(params, options);
  const selectedId = selectedUserFromParams(params);
  const selected = selectedId === null ? null : users.find((u) => u.id === selectedId) ?? null;
  const returnFocusTo = useRef<number | null>(null);

  const sorted = options.requests ? sortUsers(users) : [...users].sort((a, b) => a.id - b.id);
  const visible = sorted.filter((u) => matchesUser(u, filters));
  const pages = Math.max(1, Math.ceil(visible.length / USERS_PAGE_SIZE));
  const page = Math.min(filters.page, pages);
  const start = (page - 1) * USERS_PAGE_SIZE;
  const shown = visible.slice(start, start + USERS_PAGE_SIZE);
  const count = (pred: (u: AdminUser) => boolean) => users.filter(pred).length;

  useEffect(() => {
    if (selected !== null || returnFocusTo.current === null) return;
    const id = returnFocusTo.current;
    returnFocusTo.current = null;
    document.querySelector<HTMLButtonElement>(`[data-user-open="${id}"]`)?.focus();
  }, [selected]);

  // Read the current URL inside the updater so quick successive changes do not
  // overwrite each other with this render's (stale) filters.
  function update(change: Partial<UserFilters>, replace = false) {
    setParams((p) => userFiltersToParams(p, { ...userFiltersFromParams(p, options), page: 1, ...change }), { replace });
  }

  function open(id: number) {
    setParams((p) => {
      const next = new URLSearchParams(p);
      next.set("user", String(id));
      return next;
    });
  }

  function close() {
    if (selected) returnFocusTo.current = selected.id;
    setParams((p) => {
      const next = new URLSearchParams(p);
      next.delete("user");
      return next;
    });
  }

  const toolbar = (
    <div className="flex flex-wrap items-center gap-2.5" role="search" aria-label="Kullanıcı ara ve filtrele">
      <input
        type="search"
        value={filters.q}
        onChange={(e) => update({ q: e.target.value.slice(0, 254) }, true)}
        maxLength={254}
        placeholder="Kullanıcı adı veya e-posta ara…"
        aria-label="Kullanıcı adı veya e-posta ara"
        data-testid="admin-users-search"
        className="min-h-10 min-w-0 flex-1 basis-60 rounded-lg border border-surface-border bg-surface px-3 text-sm text-slate-200 placeholder:text-slate-500"
      />
      {options.roles.length > 0 ? (
        <Segmented<RoleFilter>
          label="Rol"
          value={filters.role}
          onChange={(role) => update({ role })}
          options={[
            { value: "all", label: "Tümü" },
            ...options.roles.map((role) => ({ value: role, label: roleLabel(role) })),
          ]}
        />
      ) : null}
      <Segmented<StatusFilter>
        label="Durum"
        value={filters.status}
        onChange={(status) => update({ status })}
        options={[
          { value: "all", label: "Tümü" },
          ...(options.requests
            ? [{ value: "pending" as const, label: `Talep var · ${count((u) => !!u.requested_role)}` }]
            : []),
          { value: "active", label: "Etkin" },
          { value: "inactive", label: `Pasif · ${count((u) => !u.is_active)}` },
          { value: "unverified", label: `Doğrulanmamış · ${count((u) => !u.email_verified)}` },
        ]}
      />
    </div>
  );

  const pager =
    visible.length > USERS_PAGE_SIZE ? (
      <div className="flex items-center justify-end gap-2 text-sm text-slate-400">
        <span className="tabular-nums">{`${start + 1}–${Math.min(start + USERS_PAGE_SIZE, visible.length)} / ${visible.length}`}</span>
        <button type="button" aria-label="Önceki sayfa" disabled={page <= 1} onClick={() => update({ page: page - 1 })} className={BTN}>
          Önceki
        </button>
        <button type="button" aria-label="Sonraki sayfa" disabled={page >= pages} onClick={() => update({ page: page + 1 })} className={BTN}>
          Sonraki
        </button>
      </div>
    ) : null;

  const list =
    users.length === 0 ? (
      <EmptyState title="Henüz kayıtlı hesap yok." />
    ) : shown.length === 0 ? (
      <EmptyState title="Bu filtrelere uyan hesap yok." description="Arama metnini veya filtreleri değiştirin." />
    ) : isDesktop ? (
      <div className="overflow-x-auto">
        <table aria-label="Hesaplar" className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-surface-border text-[11px] uppercase tracking-wider text-slate-400">
              <th scope="col" className="px-2.5 py-2 font-semibold">Kullanıcı</th>
              <th scope="col" className="px-2.5 py-2 font-semibold">Rol</th>
              <th scope="col" className="px-2.5 py-2 font-semibold">Durum</th>
              <th scope="col" className="px-2.5 py-2 font-semibold">MFA</th>
              <th scope="col" className="px-2.5 py-2 font-semibold">Son giriş</th>
              <th scope="col" className="px-2.5 py-2 font-semibold">Kayıt</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((u) => (
              <tr
                key={u.id}
                data-testid={`admin-user-${u.username}`}
                aria-selected={selected?.id === u.id}
                onClick={() => open(u.id)}
                className={`cursor-pointer border-b border-surface-border transition hover:bg-accent/5 ${
                  selected?.id === u.id ? "bg-accent/10" : ""
                }`}
              >
                <td className="px-2.5 py-2.5"><OpenButton user={u} actor={actor} onOpen={() => open(u.id)} /></td>
                <td className="px-2.5 py-2.5"><RoleCell user={u} requests={options.requests} /></td>
                <td className="px-2.5 py-2.5"><StatusPills user={u} /></td>
                <td className="px-2.5 py-2.5"><MfaPill user={u} /></td>
                <td className="whitespace-nowrap px-2.5 py-2.5 text-xs tabular-nums text-slate-300">{lastLoginLabel(u)}</td>
                <td className="whitespace-nowrap px-2.5 py-2.5 text-xs tabular-nums text-slate-300">{formatDate(u.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    ) : (
      <ul className="space-y-2.5">
        {shown.map((u) => (
          <li key={u.id} data-testid={`admin-user-${u.username}`} className="rounded-xl border border-surface-border bg-surface-raised p-3.5">
            <OpenButton user={u} actor={actor} onOpen={() => open(u.id)} />
            <div className="mt-2.5 flex flex-wrap gap-1">
              <RoleCell user={u} requests={options.requests} />
              <StatusPills user={u} />
              <MfaPill user={u} />
            </div>
            <p className="mt-2 text-xs text-slate-400">Son giriş: {lastLoginLabel(u)}</p>
          </li>
        ))}
      </ul>
    );

  const panel = selected ? (
    // key: başka hesaba geçince kaydedilmemiş rol seçimi, açık onay soruları
    // ve hata durumu önceki hesaptan taşınmasın.
    <UserDetailPanel
      key={selected.id}
      user={selected}
      actor={actor}
      mode={isDesktop ? "side" : "sheet"}
      onClose={close}
      onUpdated={onUpdated}
      onDeleted={(u) => {
        returnFocusTo.current = null;
        onDeleted(u);
      }}
      onShowAudit={onShowAudit}
    />
  ) : null;

  return (
    <div className={isDesktop && selected ? "grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_380px]" : ""}>
      <div className="glass space-y-3 rounded-2xl p-4">
        {toolbar}
        {visible.length !== users.length && users.length > 0 ? (
          <p aria-live="polite" className="text-xs text-slate-400" data-testid="admin-users-filtered">
            {visible.length} / {users.length} hesap gösteriliyor
          </p>
        ) : null}
        {list}
        {pager}
      </div>
      {panel}
    </div>
  );
}
