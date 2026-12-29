/**
 * Hesap paneli · güvenlik işlemleri (iki yönetici seviyesinde de): oturumları
 * kapatma, parola sıfırlama e-postası, MFA sıfırlama.
 */
import {
  describePasswordResetError,
  resetUserMfa,
  revokeUserSessions,
  sendPasswordReset,
} from "@/auth/adminUsersApi";
import type { AdminUser } from "@/auth/authTypes";

import { ConfirmedAction } from "./ConfirmedAction";

interface Props {
  user: AdminUser;
  /** The account cannot be changed by this administrator. */
  locked: boolean;
  onUpdated: (user: AdminUser) => void;
  /** An action was written to the audit log. */
  onDone: () => void;
}

function passwordResetUnavailable(user: AdminUser): string | null {
  if (!user.is_active) return "Hesap pasif; önce etkinleştirin.";
  return user.email_verified ? null : "E-posta adresi doğrulanmamış.";
}

export function AccountSecurityActions({ user, locked, onUpdated, onDone }: Props) {
  const name = user.username;
  return (
    <div className="space-y-4">
      <ConfirmedAction
        title="Açık oturumlar"
        description="Bütün cihazlardaki oturumlar kapanır."
        disabled={locked}
        buttonLabel="Oturumları kapat"
        question={`${name} hesabının bütün oturumları kapatılsın mı?`}
        confirmLabel="Evet, oturumları kapat"
        run={async () => {
          await revokeUserSessions(user.id);
          onDone();
          return { text: `${name} hesabının bütün oturumları kapatıldı; yeniden giriş yapabilir.` };
        }}
      />
      <ConfirmedAction
        title="Parola"
        description="Kod, hesabın kayıtlı adresine gider."
        unavailable={locked ? null : passwordResetUnavailable(user)}
        disabled={locked}
        buttonLabel="Parola sıfırlama e-postası gönder"
        question={`${name} hesabının kayıtlı adresine parola sıfırlama e-postası gönderilsin mi?`}
        confirmLabel="Evet, gönder"
        describeError={describePasswordResetError}
        run={async () => {
          await sendPasswordReset(user.id);
          onDone();
          return {
            text: "Parola sıfırlama e-postasının gönderimi başlatıldı; kod kullanılana kadar mevcut parola geçerli kalır.",
          };
        }}
      />
      <ConfirmedAction
        title="İki aşamalı doğrulama"
        description="Kurulum ve kurtarma kodları silinir, oturumlar kapanır."
        unavailable={locked || user.mfa_enabled ? null : "Bu hesapta MFA kapalı."}
        disabled={locked}
        buttonLabel="MFA'yı sıfırla"
        question={`${name} hesabının iki aşamalı doğrulaması sıfırlansın mı? Hesap yalnızca parolayla korunur, oturumları da kapanır.`}
        confirmLabel="Evet, sıfırla"
        run={async () => {
          const { email_delivery } = await resetUserMfa(user.id);
          onUpdated({ ...user, mfa_enabled: false });
          onDone();
          return {
            text: `${name} hesabının iki aşamalı doğrulaması sıfırlandı ve oturumları kapatıldı.`,
            warning:
              email_delivery === "not_configured"
                ? "Hesap sahibine e-posta gönderilemedi, kendiniz haber verin."
                : undefined,
          };
        }}
      />
    </div>
  );
}
