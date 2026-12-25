import { useContext } from "react";

import { roleLabel } from "@/auth/roleLabels";
import { AuthContext } from "@/auth/useAuth";
import { isAdminRole, resolveReportAudience } from "./reportAudience";
import type { ReportAudience } from "./reportAudience";

export interface ReportSession {
  audience: ReportAudience;
  /** Oturumdaki hesabın rol etiketi; doğrulanmış oturum yoksa `null`. */
  accountRoleLabel: string | null;
  /** Yönetim panelini görür (yalnızca `admin`). */
  isAdmin: boolean;
}

/**
 * Oturum rolünden rapor görünümünü seçer. Auth bağlamı yoksa veya oturum
 * doğrulanmamışsa en az ayrıcalıklı görünüm (günlük kullanıcı) döner.
 */
export function useReportSession(): ReportSession {
  const auth = useContext(AuthContext);
  if (!auth || auth.status !== "authenticated" || !auth.user) {
    return { audience: "everyday", accountRoleLabel: null, isAdmin: false };
  }
  return {
    audience: resolveReportAudience(auth.user.role),
    accountRoleLabel: roleLabel(auth.user.role),
    isAdmin: isAdminRole(auth.user.role),
  };
}

export function useReportAudience(): ReportAudience {
  return useReportSession().audience;
}
