/**
 * Denetim kaydı yardımcıları: yerel gün ↔ UTC dönüşümü (gece yarısı ve yaz
 * saati sınırı), güne göre gruplama, hedef adı ve adreste tutulan filtreler.
 */
import { describe, expect, it } from "vitest";

import {
  AUDIT_GROUPS,
  auditActionLabel,
  auditDetailText,
  auditFiltersFromParams,
  auditFiltersToParams,
  auditTargetLabel,
  dayHeading,
  groupActions,
  isSecurityAction,
  localDayKey,
  localDayRangeToUtc,
} from "@/lib/adminAudit";
import type { AuditEntry } from "@/auth/authTypes";

const IST = "Europe/Istanbul";

describe("localDayKey", () => {
  it("Türkiye saatiyle 00:30'daki kaydı o yerel güne koyar, UTC gününe değil", () => {
    // 2026-12-26 00:30 İstanbul (UTC+3) = 2026-12-25 21:30Z
    expect(localDayKey("2026-12-25T21:30:00Z", IST)).toBe("2026-12-26");
    expect(localDayKey("2026-12-25T21:30:00Z", "UTC")).toBe("2026-12-25");
    expect(localDayKey("2026-12-25T20:59:59Z", IST)).toBe("2026-12-25");
  });

  it("bozuk zamanda null döner", () => {
    expect(localDayKey("dün", IST)).toBeNull();
  });
});

describe("localDayRangeToUtc", () => {
  it("yerel gün başını UTC'ye çevirir; bitiş günü dahildir (ertesi gün başı hariç)", () => {
    expect(localDayRangeToUtc("2026-12-26", "2026-12-26", IST)).toEqual({
      since: "2026-12-25T21:00:00Z",
      until: "2026-12-26T21:00:00Z",
    });
    expect(localDayRangeToUtc("2026-12-01", "2026-12-31", IST)).toEqual({
      since: "2026-11-30T21:00:00Z",
      until: "2026-12-31T21:00:00Z",
    });
  });

  it("00:30 kaydı tek günlük filtrenin içinde kalır", () => {
    const { since, until } = localDayRangeToUtc("2026-12-26", "2026-12-26", IST)!;
    const at = Date.parse("2026-12-25T21:30:00Z");
    expect(at >= Date.parse(since!) && at < Date.parse(until!)).toBe(true);
  });

  it("yaz saati değişen günde gerçek gün başını bulur", () => {
    // Berlin: 2026-03-29 02:00'de UTC+1 → UTC+2
    expect(localDayRangeToUtc("2026-03-29", "2026-03-29", "Europe/Berlin")).toEqual({
      since: "2026-03-28T23:00:00Z",
      until: "2026-03-29T22:00:00Z",
    });
  });

  it("tek uçlu aralıkları destekler", () => {
    expect(localDayRangeToUtc("2026-12-26", "", IST)).toEqual({ since: "2026-12-25T21:00:00Z" });
    expect(localDayRangeToUtc("", "2026-12-26", IST)).toEqual({ until: "2026-12-26T21:00:00Z" });
    expect(localDayRangeToUtc("", "", IST)).toEqual({});
  });

  it("ters veya bozuk aralıkta null döner (istek gönderilmez)", () => {
    expect(localDayRangeToUtc("2026-12-27", "2026-12-26", IST)).toBeNull();
    expect(localDayRangeToUtc("2026-02-30", "", IST)).toBeNull();
    expect(localDayRangeToUtc("26.12.2026", "", IST)).toBeNull();
  });
});

describe("dayHeading", () => {
  it("bugün ve dünü adıyla, diğer günleri tarihle yazar", () => {
    expect(dayHeading("2026-12-26", "2026-12-26")).toBe("Bugün");
    expect(dayHeading("2026-12-25", "2026-12-26")).toBe("Dün");
    expect(dayHeading("2026-12-24", "2026-12-26")).toBe("24 Aralık 2026");
    expect(dayHeading("2026-03-01", "2026-03-02")).toBe("Dün");
  });
});

describe("işlem türleri", () => {
  it("bilinen işlemleri Türkçe adlandırır, bilinmeyeni olduğu gibi bırakır", () => {
    expect(auditActionLabel("role")).toBe("Rol değişti");
    expect(auditActionLabel("account-self-delete")).toBe("Hesabını kendisi sildi");
    expect(auditActionLabel("yeni-olay")).toBe("yeni-olay");
  });

  it("güvenlik olaylarını ayırır; MFA'nın kapatılması da güvenlik olayıdır", () => {
    expect(isSecurityAction("mfa-throttled")).toBe(true);
    expect(isSecurityAction("provider-key-duplicate")).toBe(true);
    expect(isSecurityAction("mfa-disable")).toBe(true);
    expect(isSecurityAction("mfa-enable")).toBe(false);
    expect(isSecurityAction("role")).toBe(false);
  });

  it("MFA kapatma hem Güvenlik olayları hem MFA filtresinde istenir", () => {
    expect(groupActions("security", "system")).toEqual(["mfa-throttled", "provider-key-duplicate", "mfa-disable", "mfa-reset"]);
    expect(groupActions("mfa", "system")).toEqual(["mfa-enable", "mfa-disable", "mfa-reset"]);
    expect(groupActions("all", "system")).toBeUndefined();
  });

  it("yeni yönetim işlemlerini adlandırır, süzer ve ayrıntısını çevirir", () => {
    const grouped = new Set(AUDIT_GROUPS.flatMap((g) => g.actions));
    for (const action of ["sessions-revoke", "password-reset-email", "mfa-reset", "registration",
      "announcement-set", "announcement-clear", "announcement-delete", "ai-settings", "cache-clear", "audit-export"]) {
      expect(auditActionLabel(action)).not.toBe(action);
      expect(grouped.has(action)).toBe(true);
    }
    expect(auditDetailText("status", "active->inactive; reason=uzun süre yok; bitti")).toEqual({
      text: "Etkin → Pasif · Sebep: uzun süre yok; bitti", raw: false });
    expect(auditDetailText("registration", "open->closed")).toEqual({ text: "Açık → Kapalı", raw: false });
    expect(auditDetailText("announcement-delete", "id=7")).toEqual({ text: "Duyuru no: 7", raw: false });
    expect(auditDetailText("ai-settings", "enabled=on->off user=10->20 server=40->50")).toEqual({
      text: "Açık → Kapalı · Kullanıcı limiti: 10 → 20 · Sunucu limiti: 40 → 50", raw: false,
    });
    expect(auditDetailText("ai-settings", "enabled=on->off model=x")).toEqual({ text: "enabled=on->off model=x", raw: true });
    expect(auditDetailText("announcement-set", "level=warning until=-")).toEqual({ text: "Uyarı · Bitiş yok", raw: false });
    expect(auditDetailText("audit-export", "rows=10000 total=12500")).toEqual({
      text: "12500 kaydın en yeni 10000 satırı", raw: false });
    expect(auditDetailText("audit-export", "rows=5 total=5")).toEqual({ text: "5 satır", raw: false });
  });

  it("her grubun işlemleri boş değildir", () => {
    for (const group of AUDIT_GROUPS) expect(group.actions.length).toBeGreaterThan(0);
  });
});

function entry(over: Partial<AuditEntry>): AuditEntry {
  return {
    id: 1, at: "2026-12-26T10:00:00Z", actor: "admin", actor_account_id: null,
    target_id: 12, action: "role", detail: null, ...over,
  };
}

describe("auditTargetLabel", () => {
  it("hedefsiz kayıtta tire döner", () => {
    expect(auditTargetLabel(entry({ target_id: null }))).toBe("—");
  });

  it("adı bilinmeyen hedefte 'Silinmiş hesap #12' yazar", () => {
    expect(auditTargetLabel(entry({ target_username: null, target_exists: false }))).toBe("Silinmiş hesap #12");
  });

  it("adı olan ama silinmiş hesabı işaretler", () => {
    expect(auditTargetLabel(entry({ target_username: "mert", target_exists: false }))).toBe("mert #12 (silindi)");
  });

  it("var olan hesabı adıyla yazar", () => {
    expect(auditTargetLabel(entry({ target_username: "mert", target_exists: true }))).toBe("mert #12");
  });

  it("alanları olmayan eski yanıtta numarayı gösterir", () => {
    expect(auditTargetLabel(entry({}))).toBe("#12");
  });
});

describe("adresteki denetim filtreleri", () => {
  it("geçerli değerleri okur, bozukları atar", () => {
    const f = auditFiltersFromParams(new URLSearchParams("group=security&account=7&from=2026-12-01&to=2026-12-26&page=3"));
    expect(f).toEqual({ group: "security", account: 7, from: "2026-12-01", to: "2026-12-26", page: 3 });
    const bad = auditFiltersFromParams(new URLSearchParams("group=x&account=-1&from=dün&page=0"));
    expect(bad).toEqual({ group: "all", account: null, from: "", to: "", page: 1 });
  });

  it("varsayılanları adrese yazmaz, diğer parametreleri korur", () => {
    const base = new URLSearchParams("tab=audit");
    const p = auditFiltersToParams(base, { group: "mfa", account: null, from: "", to: "2026-12-26", page: 2 });
    expect(p.toString()).toBe("tab=audit&group=mfa&to=2026-12-26&page=2");
    expect(auditFiltersToParams(p, { group: "all", account: null, from: "", to: "", page: 1 }).toString()).toBe("tab=audit");
  });
});

describe("auditDetailText: ayrıntılar Türkçe, tanınmayan olduğu gibi", () => {
  const tr = (action: string, detail: string | null) => auditDetailText(action, detail);

  it("rol değişikliği", () => {
    expect(tr("role", "user->analyst")).toEqual({ text: "Normal Kullanıcı → SOC Ekip Üyesi", raw: false });
    expect(tr("role", "analyst->admin")?.text).toBe("SOC Ekip Üyesi → Yönetici");
  });

  it("SOC talebi kararı ve gönderimi", () => {
    expect(tr("role-request", "approve: user->analyst")?.text).toBe("Onaylandı: Normal Kullanıcı → SOC Ekip Üyesi");
    expect(tr("role-request", "reject")?.text).toBe("Reddedildi");
    expect(tr("role-request", "reject: user->analyst")?.text).toBe("Reddedildi: Normal Kullanıcı → SOC Ekip Üyesi");
    expect(tr("role-request-submitted", "user->analyst")?.text).toBe("Talep: Normal Kullanıcı → SOC Ekip Üyesi");
  });

  it("hesap durumu", () => {
    expect(tr("status", "active->inactive")?.text).toBe("Etkin → Pasif");
    expect(tr("status", "inactive->active")?.text).toBe("Pasif → Etkin");
    expect(tr("status", "active->active")?.text).toBe("Değişmedi: Etkin");
  });

  it("silme ve kendi hesabını silme", () => {
    expect(tr("delete", "username=ayse role=user")?.text).toBe("Ad: ayse · Rol: Normal Kullanıcı");
    expect(tr("delete", "username=ayse role=user username_released=true")?.text).toBe(
      "Ad: ayse · Rol: Normal Kullanıcı · Kullanıcı adı hemen serbest bırakıldı",
    );
    expect(tr("account-self-delete", "role=analyst")?.text).toBe("Rol: SOC Ekip Üyesi");
  });

  it("güvenlik olayları", () => {
    expect(tr("mfa-throttled", "5 failed codes in 15 min")?.text).toBe("15 dakikada 5 hatalı kod");
    expect(tr("provider-key-duplicate", "virustotal")?.text).toBe("Provider: virustotal");
  });

  it("ayrıntı yoksa hiçbir şey göstermez", () => {
    expect(tr("mfa-enable", null)).toBeNull();
    expect(tr("role", "")).toBeNull();
    expect(tr("role", "   ")).toBeNull();
  });

  it("tanınmayan biçim, rol ya da işlem olduğu gibi gösterilir; hata vermez", () => {
    const raw = (text: string) => ({ text, raw: true });
    expect(tr("role", "user->superuser")).toEqual(raw("user->superuser"));
    expect(tr("role", "approve: user->analyst")).toEqual(raw("approve: user->analyst"));
    expect(tr("role-request", "maybe: user->analyst")).toEqual(raw("maybe: user->analyst"));
    expect(tr("status", "active->paused")).toEqual(raw("active->paused"));
    expect(tr("delete", "username=ayse role=root")).toEqual(raw("username=ayse role=root"));
    // 200 karakterde kesilmiş ayrıntı:
    expect(tr("delete", "username=ayse rol")).toEqual(raw("username=ayse rol"));
    expect(tr("mfa-throttled", "too many")).toEqual(raw("too many"));
    expect(tr("future-action", "x->y")).toEqual(raw("x->y"));
    // Prototip adları rol sayılmaz.
    expect(tr("role", "constructor->toString")).toEqual(raw("constructor->toString"));
  });
});
