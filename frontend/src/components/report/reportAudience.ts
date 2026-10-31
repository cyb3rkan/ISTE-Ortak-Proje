/**
 * Rapor görünümünün (günlük kullanıcı / analist) kimliği doğrulanmış hesabın
 * rolünden seçilmesi.
 *
 * Rol kaynağı: `AuthUser.role` — backend `POST /auth/login`, `POST /auth/refresh`
 * ve `GET /auth/me` yanıtlarındaki `user.role` (bkz. `auth/authTypes.ts`).
 * Kullanıcı rapor ekranında görünümü değiştiremez.
 *
 * Eşleme: YALNIZCA `analyst` SOC/analist raporunu görür. `admin` bir
 * yönetim rolüdür, SOC analisti rolü değildir; otomatik olarak analist
 * sayılmaz ve günlük görünümü alır. Rol yoksa (auth kapalı, oturum yok) veya
 * beklenmeyen bir değer geldiyse de en az ayrıcalıklı görünüm kullanılır.
 *
 * GÜVENLİK: Bu yalnızca bir sunum kararıdır, erişim kontrolü değildir.
 * Backend bugün her kimliği doğrulanmış kullanıcıya aynı tam DTO'yu döndürür;
 * gerçek ayrım için backend'de rol bazlı DTO filtrelemesi gerekir.
 */

export type ReportAudience = "everyday" | "analyst";

export function resolveReportAudience(role: unknown): ReportAudience {
  return role === "analyst" ? "analyst" : "everyday";
}
