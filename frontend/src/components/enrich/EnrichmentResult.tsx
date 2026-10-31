import type { ReportAudience } from "@/components/report/reportAudience";
import { ReportView } from "@/components/report/ReportView";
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
}

export function EnrichmentResult({
  result,
  audience = "everyday",
  accountRoleLabel,
}: EnrichmentResultProps) {
  return <ReportView result={result} audience={audience} accountRoleLabel={accountRoleLabel} />;
}
