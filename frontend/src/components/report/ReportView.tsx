import type { EnrichmentDTO } from "@/types/api";
import { AdminOperationsPanel } from "./AdminOperationsPanel";
import { AnalystReport } from "./AnalystReport";
import { EverydayReport } from "./EverydayReport";
import { effectiveAudience } from "./reportAudience";
import type { ReportAudience } from "./reportAudience";

interface ReportViewProps {
  result: EnrichmentDTO;
  audience: ReportAudience;
  /**
   * Oturumdaki hesabın rol etiketi (`useReportSession`). `null`: doğrulanmış
   * oturum/rol yok. Verilmezse bilgi satırı gösterilmez.
   */
  accountRoleLabel?: string | null;
  /** Yönetici hesabı: sunucu `meta.admin` gönderdiyse yönetim paneli gösterilir. */
  isAdmin?: boolean;
  /**
   * Sonuç çalışma alanının içinde: IOC ve kopyalama zaten karar başlığında
   * (VerdictHero) olduğu için raporda tekrarlanmaz.
   */
  embedded?: boolean;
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
    </p>
  );
}

/**
 * Rol bazlı render sınırı: yalnızca seçilen ağaç mount edilir. Analist ağacı
 * günlük görünümde DOM'a hiç girmez.
 */
export function ReportView({
  result,
  audience: sessionAudience,
  accountRoleLabel,
  isAdmin = false,
  embedded = false,
}: ReportViewProps) {
  // The server is the authority: an "everyday" response never opens the
  // technical view, whatever the session role says.
  const audience = effectiveAudience(sessionAudience, result.meta);
  return (
    <article aria-label="Analiz raporu" data-audience={audience}>
      {accountRoleLabel !== undefined ? (
        <AudienceNotice audience={audience} accountRoleLabel={accountRoleLabel} />
      ) : null}
      {audience === "analyst" ? (
        <AnalystReport result={result} showIndicator={!embedded} />
      ) : (
        <EverydayReport result={result} showIndicator={!embedded} />
      )}
      {isAdmin && audience === "analyst" ? (
        <AdminOperationsPanel block={result.meta?.admin} />
      ) : null}
    </article>
  );
}
