/**
 * Yönetici sayfalarında paylaşılan küçük parçalar: rozetler, MFA uyarısı,
 * hesap işlemi kuralları ve tarih biçimleri.
 */
import type { ReactNode } from "react";
import { Link } from "react-router";

import { isSystemAdmin } from "@/auth/adminLevel";
import type { AdminUser, AssignableRole, AuthUser } from "@/auth/authTypes";
import { auditDetailText } from "@/lib/adminAudit";

export type AccountRole = Exclude<AssignableRole, "admin">;
export const ACCOUNT_ROLES: readonly AccountRole[] = ["user", "analyst"];

export interface AccessRules {
  isSelf: boolean;
  /** Why the account is read-only; null when something can be done with it. */
  lockReason: string | null;
  /** Decide the SOC request and switch between user and analyst. */
  canChangeRole: boolean;
  /** Activate / deactivate, end sessions, reset the password or MFA. */
  canManage: boolean;
  canPromote: boolean;
  canDemote: boolean;
  canDelete: boolean;
}

/**
 * What `actor` may do with `target` (contract: "Yönetici seviyeleri"). The
 * manager runs user and analyst accounts, the system administrator the admin
 * accounts. This only decides what is shown; the server enforces it.
 */
export function accessRules(target: AdminUser, actor: AuthUser): AccessRules {
  const isSelf = target.username === actor.username;
  const system = isSystemAdmin(actor);
  const admin = target.role === "admin";
  const open = !isSelf && system === admin;
  return {
    isSelf,
    lockReason: isSelf
      ? "Kendi hesabınızı buradan değiştiremezsiniz."
      : admin && !system
        ? "Yönetici hesaplarını yalnızca Sistem Yöneticisi değiştirebilir."
        : null,
    canChangeRole: open && !system,
    canManage: open,
    canPromote: !isSelf && system && !admin,
    canDemote: open && system,
    canDelete: !isSelf && system,
  };
}

export function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? iso
    : date.toLocaleDateString("tr-TR", { day: "numeric", month: "short", year: "numeric" });
}

export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString("tr-TR", { dateStyle: "medium", timeStyle: "short" });
}

/** Son giriş: null = kayıt yok (bu özellikten önceki girişler bilinmiyor); undefined = backend alanı göndermiyor. */
export function lastLoginLabel(user: AdminUser): string {
  if (user.last_login_at === undefined) return "—";
  return user.last_login_at === null ? "Kayıt yok" : formatDateTime(user.last_login_at);
}

export function initials(username: string): string {
  const parts = username.split(/[._\-\s]+/).filter(Boolean);
  const letters = parts.length > 1 ? parts[0][0] + parts[1][0] : username.slice(0, 2);
  return letters.toLocaleUpperCase("tr-TR");
}

export function Avatar({ username, size = "md" }: { username: string; size?: "sm" | "md" | "lg" }) {
  const cls = { sm: "h-8 w-8 text-xs rounded-lg", md: "h-9 w-9 text-xs rounded-lg", lg: "h-11 w-11 text-sm rounded-xl" }[size];
  return (
    <span
      aria-hidden="true"
      className={`grid flex-none place-items-center bg-[linear-gradient(135deg,rgb(var(--accent-rgb)/0.4),rgb(var(--accent-rgb)/0.12))] font-bold text-slate-100 ${cls}`}
    >
      {initials(username)}
    </span>
  );
}

export type PillTone = "neutral" | "ok" | "warn" | "off" | "admin" | "analyst" | "request" | "danger";

const PILL: Readonly<Record<PillTone, string>> = {
  neutral: "border-surface-border text-slate-300",
  ok: "border-emerald-400/30 text-emerald-200",
  warn: "border-amber-400/35 text-amber-200",
  off: "border-slate-400/30 bg-slate-400/10 text-slate-300",
  // Yönetici: turkuaz (panelinin rengi). SOC: mavi; iki etiket yan yana ayırt edilsin.
  admin: "border-teal-400/50 bg-teal-400/15 text-teal-300",
  analyst: "border-blue-400/45 bg-blue-400/10 text-blue-300",
  request: "border-amber-400/45 bg-amber-400/10 text-amber-200",
  danger: "border-orange-400/45 bg-orange-400/10 text-orange-200",
};

export function Pill({ tone, children, testId }: { tone: PillTone; children: ReactNode; testId?: string }) {
  return (
    <span
      data-testid={testId}
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 text-xs ${PILL[tone]}`}
    >
      {children}
    </span>
  );
}

export function roleTone(role: string): PillTone {
  return role === "admin" ? "admin" : role === "analyst" ? "analyst" : "neutral";
}

/** Güvenlik olayı işareti: renk tek başına anlam taşımasın diye simge + metin. */
export function SecurityMark() {
  return (
    <Pill tone="danger">
      <span aria-hidden="true" className="font-bold">!</span>
      Güvenlik olayı
    </Pill>
  );
}

export function MfaRequiredNotice() {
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

export const BTN =
  "inline-flex min-h-9 items-center justify-center gap-1.5 rounded-lg border border-surface-border bg-surface-raised px-3 text-sm text-slate-200 transition hover:border-accent/50 disabled:cursor-not-allowed disabled:opacity-50";
export const BTN_PRIMARY =
  "inline-flex min-h-9 items-center justify-center gap-1.5 rounded-lg bg-[linear-gradient(135deg,var(--button-from),var(--button-to))] px-3 text-sm font-medium text-white shadow-[0_6px_20px_rgb(var(--accent-rgb)/0.25)] transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50";
export const BTN_DANGER =
  "inline-flex min-h-9 items-center justify-center gap-1.5 rounded-lg border border-red-500/40 bg-red-500/5 px-3 text-sm text-red-200 transition hover:bg-red-500/10 disabled:cursor-not-allowed disabled:opacity-50";

/**
 * Denetim ayrıntısı: Türkçe'ye çevrilir ("Onaylandı: Normal Kullanıcı → SOC
 * Ekip Üyesi"); tanınmayan biçim olduğu gibi, eş aralıklı gösterilir.
 * Her kelime bölünmeyen bir kutudur: satıra sığmazsa kelime arasından alt
 * satıra geçer (tarayıcı aksi halde "analyst- / >user" gibi kısa çizgiden de
 * kırar). Satırdan uzun tek bir kelime ancak o zaman bölünür.
 */
export function AuditDetail({ action, detail }: { action: string; detail: string | null }) {
  const shown = auditDetailText(action, detail);
  if (!shown) return null;
  const words = shown.text.split(/\s+/).filter(Boolean);
  return (
    <span className={shown.raw ? "font-mono" : undefined} data-testid="audit-detail">
      {words.map((word, i) => (
        <span key={i}>
          {i > 0 ? " " : null}
          <span className="inline-block max-w-full wrap-anywhere">{word}</span>
        </span>
      ))}
    </span>
  );
}
