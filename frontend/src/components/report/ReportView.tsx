import type { EnrichmentDTO } from "@/types/api";
import { AnalystReport } from "./AnalystReport";
import { EverydayReport } from "./EverydayReport";
import type { ReportAudience } from "./reportAudience";

interface ReportViewProps {
  result: EnrichmentDTO;
  audience: ReportAudience;
  /**
   * Oturumdaki hesabın rol etiketi (`useReportSession`). `null`: doğrulanmış
   * oturum/rol yok. Verilmezse bilgi satırı gösterilmez.
   */
  accountRoleLabel?: string | null;
}

/**
 * Hangi raporun hangi hesap rolüyle gösterildiğini söyleyen salt metin.
 * Görünüm değiştirme kontrolü yoktur.
 */
function AudienceNotice({
  audience,
  accountRoleLabel,
}: {
  audience: ReportAudience;
  accountRoleLabel: string | null;
}) {
  return (
    <p
      data-testid="report-audience-notice"
      className="mb-4 rounded-md border border-surface-border bg-surface-raised px-3 py-2 text-xs text-slate-400"
    >
      <span className="text-slate-200">
        {audience === "analyst" ? "SOC analist raporu" : "Sade rapor"}
      </span>
      {" · "}
      {accountRoleLabel ? (
        <>
          Hesap rolü: <span className="text-slate-200">{accountRoleLabel}</span>
        </>
      ) : (
        "Oturumda hesap rolü yok"
      )}
      {audience === "everyday" ? (
        <span className="mt-0.5 block text-slate-500">
          Teknik SOC raporu yalnızca SOC Ekip Üyesi rolündeki hesaplara gösterilir.
        </span>
      ) : null}
    </p>
  );
}

/**
 * Rol bazlı render sınırı: yalnızca seçilen ağaç mount edilir. Analist ağacı
 * günlük görünümde DOM'a hiç girmez.
 */
export function ReportView({ result, audience, accountRoleLabel }: ReportViewProps) {
  return (
    <article aria-label="Analiz raporu" data-audience={audience}>
      {accountRoleLabel !== undefined ? (
        <AudienceNotice audience={audience} accountRoleLabel={accountRoleLabel} />
      ) : null}
      {audience === "analyst" ? (
        <AnalystReport result={result} />
      ) : (
        <EverydayReport result={result} />
      )}
    </article>
  );
}
