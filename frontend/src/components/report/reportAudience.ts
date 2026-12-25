/**
 * Rapor görünümünün (günlük kullanıcı / analist) kimliği doğrulanmış hesabın
 * rolünden seçilmesi.
 *
 * Rol kaynağı: `AuthUser.role` — backend `POST /auth/login`, `POST /auth/refresh`
 * ve `GET /auth/me` yanıtlarındaki `user.role` (bkz. `auth/authTypes.ts`).
 * Kullanıcı rapor ekranında görünümü değiştiremez.
 *
 * Eşleme: `analyst` (SOC) ve `admin` teknik (analist) raporunu görür; admin
 * ayrıca yönetim panelini görür (`isAdminRole`). Rol yoksa (auth kapalı, oturum
 * yok) veya beklenmeyen bir değer geldiyse en az ayrıcalıklı görünüm kullanılır.
 *
 * GÜVENLİK: Asıl ayrım sunucudadır — backend `user` rolüne teknik alanları hiç
 * göndermez ve yanıtın hangi görünüm için hazırlandığını `meta.audience` ile
 * bildirir. Arayüz `effectiveAudience` ile ikisinden daha kısıtlı olanı kullanır;
 * bu dosya tek başına bir erişim kontrolü değildir.
 */

export type ReportAudience = "everyday" | "analyst";

export function resolveReportAudience(role: unknown): ReportAudience {
  return role === "analyst" || role === "admin" ? "analyst" : "everyday";
}

export function isAdminRole(role: unknown): boolean {
  return role === "admin";
}

/** Sunucunun bildirdiği görünümler (`meta.audience`). */
const SERVER_AUDIENCES: Record<string, ReportAudience> = {
  everyday: "everyday",
  analyst: "analyst",
  admin: "analyst",
};

/**
 * Oturum görünümü ile sunucunun yanıtı hazırladığı görünümden daha kısıtlı
 * olanı. Sunucu görünüm bildirmediyse (eski yanıt) oturum görünümü geçerlidir;
 * tanınmayan bir değer en az ayrıcalıklı görünüme düşer.
 */
export function effectiveAudience(
  session: ReportAudience,
  meta: Readonly<Record<string, unknown>> | null | undefined,
): ReportAudience {
  const declared = meta?.audience;
  if (declared === undefined || declared === null) return session;
  const server =
    typeof declared === "string" && Object.prototype.hasOwnProperty.call(SERVER_AUDIENCES, declared)
      ? SERVER_AUDIENCES[declared]
      : "everyday";
  return session === "analyst" && server === "analyst" ? "analyst" : "everyday";
}
