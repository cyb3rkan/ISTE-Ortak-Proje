/**
 * Hesap rollerinin arayüzdeki Türkçe etiketleri.
 *
 * Rol değeri yalnızca backend'den gelir (`user.role`: `POST /auth/login`,
 * `POST /auth/refresh`, `GET /auth/me`). Backend rolleri — bkz.
 * docs/tr/security/accounts-api-contract.md:
 *
 *  - `user`    → Normal Kullanıcı (public kaydın her zaman aldığı rol)
 *  - `analyst` → SOC Ekip Üyesi (kayıtta yalnızca *talep* edilebilir; yönetici onaylar)
 *  - `admin`   → Yönetici (hiçbir zaman talep edilemez)
 *
 * Her rol ayrı bir görünümdür; `admin` otomatik olarak `analyst` sayılmaz.
 */

const ROLE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  admin: "Yönetici",
  analyst: "SOC Ekip Üyesi",
  user: "Normal Kullanıcı",
});

export const UNKNOWN_ROLE_LABEL = "Rol bilinmiyor";

/** Bilinen rol için Türkçe etiket; eksik veya beklenmeyen değer için "Rol bilinmiyor". */
export function roleLabel(role: unknown): string {
  if (typeof role !== "string") return UNKNOWN_ROLE_LABEL;
  return Object.prototype.hasOwnProperty.call(ROLE_LABELS, role)
    ? ROLE_LABELS[role]
    : UNKNOWN_ROLE_LABEL;
}
