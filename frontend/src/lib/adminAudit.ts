/**
 * Denetim kaydı (GET /admin/audit) için saf yardımcılar.
 *
 *  - İşlem türleri ve grupları backend'in kabul ettiği listeyle aynıdır;
 *    listede olmayan bir değer filtrede 422 döner.
 *  - Tarih filtresi kullanıcının yerel günüyle seçilir ve UTC'ye çevrilir:
 *    başlangıç günü başı dahil, bitiş gününün ertesi gün başı hariç.
 *  - Gruplama da yerel güne göre yapılır (Türkiye 00:30 kaydı o güne düşer).
 */

import type { AdminLevel } from "@/auth/adminLevel";
import { roleLabel } from "@/auth/roleLabels";
import type { AuditEntry } from "@/auth/authTypes";

export type AuditGroupKey = "all" | "security" | "roles" | "status" | "access" | "mfa" | "system";

export interface AuditGroup {
  key: Exclude<AuditGroupKey, "all">;
  label: string;
  actions: readonly string[];
}

export const AUDIT_GROUPS: readonly AuditGroup[] = [
  // MFA kapatılması ve sıfırlanması da güvenlik olayıdır; "MFA" grubunda da kalır.
  { key: "security", label: "Güvenlik olayları", actions: ["mfa-throttled", "provider-key-duplicate", "mfa-disable", "mfa-reset"] },
  { key: "roles", label: "Rol ve talepler", actions: ["role", "role-request", "role-request-submitted"] },
  { key: "status", label: "Durum ve silme", actions: ["status", "delete", "account-self-delete"] },
  { key: "access", label: "Oturum ve parola", actions: ["sessions-revoke", "password-reset-email"] },
  { key: "mfa", label: "MFA", actions: ["mfa-enable", "mfa-disable", "mfa-reset"] },
  {
    key: "system",
    label: "Sistem ve duyuru",
    actions: [
      "registration", "ai-settings", "announcement-set", "announcement-clear", "announcement-delete", "cache-clear", "audit-export",
    ],
  },
];

/** Kayıt, yapay zekâ, önbellek ve CSV işlemlerini yalnızca Sistem Yöneticisi görür. */
const MANAGER_GROUPS: readonly AuditGroup[] = AUDIT_GROUPS.map((g) =>
  g.key === "system" ? { ...g, label: "Duyuru", actions: ["announcement-set", "announcement-clear", "announcement-delete"] } : g,
);

export function auditGroups(level: AdminLevel): readonly AuditGroup[] {
  return level === "system" ? AUDIT_GROUPS : MANAGER_GROUPS;
}

const ACTION_LABELS: Readonly<Record<string, string>> = {
  role: "Rol değişti",
  "role-request": "SOC talebi karara bağlandı",
  "role-request-submitted": "SOC talebi gönderildi",
  "provider-key-duplicate": "Başka hesaptaki API key denemesi",
  status: "Hesap durumu değişti",
  delete: "Hesap silindi",
  "account-self-delete": "Hesabını kendisi sildi",
  "mfa-enable": "MFA açıldı",
  "mfa-disable": "MFA kapatıldı",
  "mfa-throttled": "MFA deneme sınırı",
  "mfa-reset": "MFA sıfırlandı",
  "sessions-revoke": "Oturumlar kapatıldı",
  "password-reset-email": "Parola sıfırlama e-postası",
  registration: "Yeni kayıt ayarı değişti",
  "announcement-set": "Duyuru yayınlandı",
  "announcement-clear": "Duyuru yayından kaldırıldı",
  "announcement-delete": "Duyuru kalıcı silindi",
  "ai-settings": "Yapay zekâ ayarı değişti",
  "cache-clear": "Önbellek temizlendi",
  "audit-export": "Denetim kaydı indirildi",
};

const SECURITY_ACTIONS = new Set(AUDIT_GROUPS.find((g) => g.key === "security")!.actions);

export function auditActionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action;
}

export function isSecurityAction(action: string): boolean {
  return SECURITY_ACTIONS.has(action);
}

export function groupActions(group: AuditGroupKey, level: AdminLevel): readonly string[] | undefined {
  return group === "all" ? undefined : auditGroups(level).find((g) => g.key === group)?.actions;
}

/** Hedef sütunu: ad (olay anında yazılan ya da mevcut hesabın), yoksa numara. */
export function auditTargetLabel(entry: AuditEntry): string {
  if (entry.target_id === null) return "—";
  const id = `#${entry.target_id}`;
  if (entry.target_username === undefined && entry.target_exists === undefined) return id;
  if (!entry.target_username) return `Silinmiş hesap ${id}`;
  return entry.target_exists === false ? `${entry.target_username} ${id} (silindi)` : `${entry.target_username} ${id}`;
}

// --- time zones ---------------------------------------------------------------------

/** The device's IANA time zone; UTC when it is missing or not usable. */
export function browserTimeZone(): string {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (!tz) return "UTC";
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return tz;
  } catch {
    return "UTC";
  }
}

const DAY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

function parts(ms: number, timeZone: string): Record<string, number> {
  const fmt = new Intl.DateTimeFormat("en-US", {
    timeZone, hourCycle: "h23",
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
  const out: Record<string, number> = {};
  for (const p of fmt.formatToParts(new Date(ms))) {
    if (p.type !== "literal") out[p.type] = Number(p.value);
  }
  return out;
}

/** Offset of `timeZone` from UTC at instant `ms`, in milliseconds. */
function offsetAt(ms: number, timeZone: string): number {
  const p = parts(ms, timeZone);
  return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(ms / 1000) * 1000;
}

/** The UTC instant of local midnight on y-m-d in `timeZone` (DST-safe). */
function localMidnightUtc(y: number, m: number, d: number, timeZone: string): number {
  const wall = Date.UTC(y, m - 1, d);
  let guess = wall - offsetAt(wall, timeZone);
  guess = wall - offsetAt(guess, timeZone);
  return guess;
}

function parseDay(day: string): [number, number, number] | null {
  const m = DAY_RE.exec(day);
  if (!m) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const check = new Date(Date.UTC(y, mo - 1, d));
  if (check.getUTCFullYear() !== y || check.getUTCMonth() !== mo - 1 || check.getUTCDate() !== d) return null;
  return [y, mo, d];
}

function toIsoZ(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function isValidDay(day: string): boolean {
  return parseDay(day) !== null;
}

/**
 * Yerel gün aralığını UTC'ye çevirir: `since` = başlangıç günü başı (dahil),
 * `until` = bitiş gününün ertesi gün başı (hariç). Boş uçlar atlanır. Bozuk
 * gün ya da ters aralıkta null döner; istek gönderilmemelidir.
 */
export function localDayRangeToUtc(
  from: string,
  to: string,
  timeZone: string = browserTimeZone(),
): { since?: string; until?: string } | null {
  const out: { since?: string; until?: string } = {};
  let sinceMs: number | undefined;
  if (from) {
    const p = parseDay(from);
    if (!p) return null;
    sinceMs = localMidnightUtc(p[0], p[1], p[2], timeZone);
    out.since = toIsoZ(sinceMs);
  }
  if (to) {
    const p = parseDay(to);
    if (!p) return null;
    const next = new Date(Date.UTC(p[0], p[1] - 1, p[2] + 1));
    const untilMs = localMidnightUtc(next.getUTCFullYear(), next.getUTCMonth() + 1, next.getUTCDate(), timeZone);
    if (sinceMs !== undefined && untilMs <= sinceMs) return null;
    out.until = toIsoZ(untilMs);
  }
  return out;
}

/** "YYYY-MM-DD" of `iso` in `timeZone`; null for a bad time. */
export function localDayKey(iso: string, timeZone: string = browserTimeZone()): string | null {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return null;
  const p = parts(ms, timeZone);
  return `${p.year}-${String(p.month).padStart(2, "0")}-${String(p.day).padStart(2, "0")}`;
}

/** "HH:MM" of `iso` in `timeZone`. */
export function localTime(iso: string, timeZone: string = browserTimeZone()): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  const p = parts(ms, timeZone);
  return `${String(p.hour).padStart(2, "0")}:${String(p.minute).padStart(2, "0")}`;
}

export function todayKey(timeZone: string = browserTimeZone(), now: number = Date.now()): string {
  return localDayKey(new Date(now).toISOString(), timeZone)!;
}

const MONTH_FMT = new Intl.DateTimeFormat("tr-TR", { timeZone: "UTC", day: "numeric", month: "long", year: "numeric" });

/** Gün başlığı: "Bugün", "Dün" ya da "24 Aralık 2026". */
export function dayHeading(dayKey: string, today: string): string {
  if (dayKey === today) return "Bugün";
  const t = parseDay(today);
  const d = parseDay(dayKey);
  if (!t || !d) return dayKey;
  const diff = (Date.UTC(t[0], t[1] - 1, t[2]) - Date.UTC(d[0], d[1] - 1, d[2])) / 86_400_000;
  if (diff === 1) return "Dün";
  return MONTH_FMT.format(new Date(Date.UTC(d[0], d[1] - 1, d[2])));
}

// --- URL state ----------------------------------------------------------------------

export interface AuditFilters {
  group: AuditGroupKey;
  account: number | null;
  from: string;
  to: string;
  page: number;
}

export const DEFAULT_AUDIT_FILTERS: AuditFilters = { group: "all", account: null, from: "", to: "", page: 1 };

const GROUP_KEYS = new Set<string>(["all", ...AUDIT_GROUPS.map((g) => g.key)]);

function positiveInt(raw: string | null): number | null {
  if (!raw || !/^\d{1,9}$/.test(raw)) return null;
  const n = Number(raw);
  return n >= 1 ? n : null;
}

export function auditFiltersFromParams(params: URLSearchParams): AuditFilters {
  const group = params.get("group") ?? "all";
  const from = params.get("from") ?? "";
  const to = params.get("to") ?? "";
  return {
    group: GROUP_KEYS.has(group) ? (group as AuditGroupKey) : "all",
    account: positiveInt(params.get("account")),
    from: isValidDay(from) ? from : "",
    to: isValidDay(to) ? to : "",
    page: positiveInt(params.get("page")) ?? 1,
  };
}

/** Filtreleri adrese yazar; varsayılan değerler yazılmaz, diğer parametreler korunur. */
export function auditFiltersToParams(base: URLSearchParams, f: AuditFilters): URLSearchParams {
  const p = new URLSearchParams(base);
  const set = (key: string, value: string | null) => (value ? p.set(key, value) : p.delete(key));
  set("group", f.group === "all" ? null : f.group);
  set("account", f.account === null ? null : String(f.account));
  set("from", f.from || null);
  set("to", f.to || null);
  set("page", f.page > 1 ? String(f.page) : null);
  return p;
}

// ---------------------------------------------------------------------------
// Ayrıntı metni: backend'in yazdığı kısa makine biçimini Türkçe okunur hale
// getirir (biçimler: docs/tr/security/accounts-api-contract.md). Tanınmayan
// her şey — yeni bir biçim, bilinmeyen rol, 200 karakterde kesilmiş metin —
// olduğu gibi gösterilir.
// ---------------------------------------------------------------------------

export interface AuditDetailText {
  text: string;
  /** true: çevrilemedi, backend'in metni aynen gösteriliyor. */
  raw: boolean;
}

const KNOWN_ROLES: ReadonlySet<string> = new Set(["user", "analyst", "admin"]);
const STATUS_LABELS: Readonly<Record<string, string>> = { active: "Etkin", inactive: "Pasif" };

function knownRole(value: string): string | null {
  return KNOWN_ROLES.has(value) ? roleLabel(value) : null;
}

function statusLabel(value: string): string | null {
  return Object.prototype.hasOwnProperty.call(STATUS_LABELS, value) ? STATUS_LABELS[value] : null;
}

/** "user->analyst" → "Normal Kullanıcı → SOC Ekip Üyesi"; tanınmazsa null. */
function roleChange(value: string): string | null {
  const m = /^([a-z]+)->([a-z]+)$/.exec(value);
  if (!m) return null;
  const from = knownRole(m[1]);
  const to = knownRole(m[2]);
  return from && to ? `${from} → ${to}` : null;
}

/** "enabled=on->off", "user=10->20", "server=40->50"; tanınmazsa null. */
function aiSettingChange(part: string): string | null {
  const onOff = /^enabled=(on|off)->(on|off)$/.exec(part);
  if (onOff) {
    const label = (v: string) => (v === "on" ? "Açık" : "Kapalı");
    return `${label(onOff[1])} → ${label(onOff[2])}`;
  }
  const limit = /^(user|server)=(\d+)->(\d+)$/.exec(part);
  return limit ? `${limit[1] === "user" ? "Kullanıcı" : "Sunucu"} limiti: ${limit[2]} → ${limit[3]}` : null;
}

function translateDetail(action: string, detail: string): string | null {
  switch (action) {
    case "role":
      return roleChange(detail);
    case "role-request-submitted": {
      const change = roleChange(detail);
      return change ? `Talep: ${change}` : null;
    }
    case "role-request": {
      if (detail === "reject") return "Reddedildi";
      if (detail === "approve") return "Onaylandı";
      const m = /^(approve|reject): (.+)$/.exec(detail);
      const change = m ? roleChange(m[2]) : null;
      if (!m || !change) return null;
      return `${m[1] === "approve" ? "Onaylandı" : "Reddedildi"}: ${change}`;
    }
    case "status": {
      // The reason is free text written by an administrator.
      const m = /^([a-z]+)->([a-z]+)(?:; reason=(.+))?$/.exec(detail);
      const from = m ? statusLabel(m[1]) : null;
      const to = m ? statusLabel(m[2]) : null;
      if (!m || !from || !to) return null;
      const change = from === to ? `Değişmedi: ${from}` : `${from} → ${to}`;
      return m[3] ? `${change} · Sebep: ${m[3]}` : change;
    }
    case "registration": {
      if (detail === "open->closed") return "Açık → Kapalı";
      return detail === "closed->open" ? "Kapalı → Açık" : null;
    }
    case "announcement-set": {
      const m = /^level=(info|warning) until=(\S+)$/.exec(detail);
      if (!m) return null;
      const level = m[1] === "warning" ? "Uyarı" : "Bilgi";
      if (m[2] === "-") return `${level} · Bitiş yok`;
      const until = new Date(m[2]);
      if (Number.isNaN(until.getTime())) return null;
      return `${level} · Bitiş: ${until.toLocaleString("tr-TR", { dateStyle: "medium", timeStyle: "short" })}`;
    }
    case "announcement-delete": {
      const m = /^id=(\d+)$/.exec(detail);
      return m ? `Duyuru no: ${m[1]}` : null;
    }
    case "ai-settings": {
      const parts = detail.split(" ").map(aiSettingChange);
      return parts.every((p) => p !== null) ? parts.join(" · ") : null;
    }
    case "audit-export": {
      const m = /^rows=(\d+) total=(\d+)$/.exec(detail);
      if (!m) return null;
      return m[1] === m[2] ? `${m[1]} satır` : `${m[2]} kaydın en yeni ${m[1]} satırı`;
    }
    case "delete": {
      const m = /^username=(\S+) role=([a-z]+)( username_released=true)?$/.exec(detail);
      const role = m ? knownRole(m[2]) : null;
      if (!m || !role) return null;
      return `Ad: ${m[1]} · Rol: ${role}${m[3] ? " · Kullanıcı adı hemen serbest bırakıldı" : ""}`;
    }
    case "account-self-delete": {
      const m = /^role=([a-z]+)$/.exec(detail);
      const role = m ? knownRole(m[1]) : null;
      return role ? `Rol: ${role}` : null;
    }
    case "mfa-throttled": {
      const m = /^(\d+) failed codes in (\d+) min$/.exec(detail);
      return m ? `${m[2]} dakikada ${m[1]} hatalı kod` : null;
    }
    case "provider-key-duplicate":
      return /^[a-z0-9_.-]+$/i.test(detail) ? `Provider: ${detail}` : null;
    default:
      return null;
  }
}

/** Denetim ayrıntısının gösterilecek metni; ayrıntı yoksa null. */
export function auditDetailText(action: string, detail: string | null): AuditDetailText | null {
  const value = detail?.trim();
  if (!value) return null;
  const text = translateDetail(action, value);
  return text === null ? { text: value, raw: true } : { text, raw: false };
}
