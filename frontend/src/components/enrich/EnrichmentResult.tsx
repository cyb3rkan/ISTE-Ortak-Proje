import type { ReportAudience } from "@/components/report/reportAudience";
import { ReportView } from "@/components/report/ReportView";
import { useReportSession } from "@/components/report/useReportAudience";
import type { EnrichmentDTO } from "@/types/api";

interface EnrichmentResultProps {
  result: EnrichmentDTO;
  /**
   * Oturum rolünden seçilir (`useReportAudience`). Verilmezse en az ayrıcalıklı
   * görünüm (günlük kullanıcı) kullanılır.
   */
  audience?: ReportAudience;
  /** Oturumdaki hesabın rol etiketi; verilirse rapor üstünde gösterilir. */
  accountRoleLabel?: string | null;
  /** Yönetim paneli; verilmezse oturum rolünden okunur. */
  isAdmin?: boolean;
}

export function EnrichmentResult({
  result,
  audience = "everyday",
  accountRoleLabel,
  isAdmin,
}: EnrichmentResultProps) {
  const session = useReportSession();
  return (
    <ReportView
      result={result}
      audience={audience}
      accountRoleLabel={accountRoleLabel}
      isAdmin={isAdmin ?? session.isAdmin}
    />
  );
}
