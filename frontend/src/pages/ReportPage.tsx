import { useId, useState } from "react";
import { useParams } from "react-router";

import { AiCommentCard } from "@/components/ai/AiCommentCard";
import { Card } from "@/components/common/Card";
import { CopyButton } from "@/components/common/CopyButton";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { asEnrichmentDTO } from "@/components/report/enrichmentShape";
import { formatTimestamp } from "@/components/report/reportLanguage";
import { ReportToc } from "@/components/report/ReportToc";
import type { TocSection } from "@/components/report/ReportToc";
import { ReportView } from "@/components/report/ReportView";
import { useReportSession } from "@/components/report/useReportAudience";
import { getReport } from "@/lib/api";
import {
  downloadTextFile,
  extensionForFormat,
  safeFilename,
} from "@/lib/download";
import { prettyJson, revealInvisible } from "@/lib/safeRender";
import { useAiComments } from "@/hooks/useAiComments";
import { useQuery } from "@/hooks/useAsync";
import type { ReportResponse } from "@/types/api";

/** Report içeriğini düz string olarak render et — asla HTML değil. */
function reportText(report: ReportResponse): string {
  if (report.format === "json") return prettyJson(report.content);
  return typeof report.content === "string"
    ? report.content
    : prettyJson(report.content);
}

/**
 * Ham rapor içeriği (yalnızca analist görünümü). Yapılandırılmış görünüm
 * gösterildiğinde içerik başlangıçta kapalıdır; kopyala/indir her zaman açıktır.
 */
/** Sections of a structured report, in reading order (ids: AnalystReport / EverydayReport). */
function reportSections(hasMitre: boolean, analyst: boolean): TocSection[] {
  if (analyst) {
    return [
      { id: "rapor-ozet", label: "Triaj özeti" },
      { id: "rapor-soc", label: "SOC bulguları" },
      ...(hasMitre ? [{ id: "rapor-mitre", label: "MITRE ATT&CK" }] : []),
      { id: "rapor-risk", label: "Risk kararı" },
      { id: "rapor-provider", label: "Provider kanıtları" },
      { id: "rapor-ai", label: "Yapay zekâ yorumu" },
      { id: "rapor-ham", label: "Ham içerik" },
    ];
  }
  return [
    { id: "rapor-ozet", label: "Özet" },
    { id: "rapor-risk", label: "Risk kararı" },
    { id: "rapor-provider", label: "Provider kanıtları" },
    ...(hasMitre ? [{ id: "rapor-mitre", label: "MITRE ATT&CK" }] : []),
    { id: "rapor-ai", label: "Yapay zekâ yorumu" },
  ];
}

function ReportBody({
  report,
  collapsible = false,
}: {
  report: ReportResponse;
  collapsible?: boolean;
}) {
  // Markdown, <pre> içinde DÜZ METİN olarak render edilir. Bilerek
  // HTML'e dönüştürülmez — markdown-to-HTML yok, dangerouslySetInnerHTML yok.
  // React string'i escape ettiği için gömülü markup yalnızca pasif metin olarak kalır.
  const text = reportText(report);
  const [open, setOpen] = useState(!collapsible);
  const contentId = useId();

  function handleDownload() {
    const ext = extensionForFormat(report.format);
    const mime = ext === "json" ? "application/json" : "text/plain";
    downloadTextFile(
      safeFilename(`report-${report.report_id}`, ext),
      text,
      mime,
    );
  }

  return (
    <Card
      title={`Ham rapor · ${report.format}`}
      action={
        <div className="flex flex-wrap gap-2">
          <span data-testid="report-copy">
            <CopyButton value={text} label="İçeriği kopyala" />
          </span>
          <button
            type="button"
            onClick={handleDownload}
            data-testid="report-download"
            className="rounded-sm border border-surface-border bg-surface px-2 py-1 text-xs text-slate-300 hover:border-accent/50"
          >
            Raporu indir
          </button>
        </div>
      }
    >
      {collapsible ? (
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-controls={contentId}
          className="mb-2 rounded-sm text-xs font-medium text-accent hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
        >
          {open ? "Ham içeriği gizle" : "Ham içeriği göster"}
        </button>
      ) : null}
      {open ? (
        <pre
          id={contentId}
          className="max-h-[60vh] overflow-auto whitespace-pre-wrap wrap-break-word rounded-md border border-surface-border bg-surface p-3 font-mono text-xs text-slate-300"
        >
          {/* Görünmez karakterler yalnızca ekranda işaretlenir; kopya/indirme ham metni kullanır. */}
          {revealInvisible(text)}
        </pre>
      ) : null}
    </Card>
  );
}

function ReportContent({ report }: { report: ReportResponse }) {
  const { audience, accountRoleLabel, isAdmin } = useReportSession();
  const comments = useAiComments();
  const stored = report.format === "json" ? asEnrichmentDTO(report.content) : null;
  const enrichment = stored
    ? { ...comments.apply({ ...stored, report_id: report.report_id }), report_id: null }
    : null;
  // The raw view and the download carry the same comment as the page.
  const entry = comments.entry(report.report_id);
  const shownReport =
    entry?.kind === "done" && stored
      ? { ...report, content: { ...(report.content as object), ai_analysis: entry.analysis } }
      : report;

  if (enrichment) {
    const analyst = audience === "analyst";
    // The analyst report always renders its MITRE section; the everyday one
    // only when there are techniques.
    const sections = reportSections(analyst || enrichment.mitre.length > 0, analyst);
    return (
      <div className="grid gap-6 lg:grid-cols-[200px_minmax(0,1fr)]">
        <aside className="hidden lg:block">
          <ReportToc sections={sections} />
        </aside>
        <div className="min-w-0 max-w-[80ch] space-y-4">
          <AiCommentCard comments={comments} reportId={report.report_id} result={enrichment} />
          <ReportView
            result={enrichment}
            audience={audience}
            accountRoleLabel={accountRoleLabel}
            isAdmin={isAdmin}
          />
          {analyst ? (
            <div id="rapor-ham" className="scroll-mt-4">
              <ReportBody report={shownReport} collapsible />
            </div>
          ) : null}
        </div>
      </div>
    );
  }

  const noComment =
    comments.enabled && report.format !== "json" ? (
      <p data-testid="ai-comment-format" className="text-sm text-slate-300">
        Yapay zekâ yorumu yalnızca JSON raporlara eklenir; bu rapor {report.format} biçiminde. Yorum almak için
        IOC'yi yeniden analiz edin.
      </p>
    ) : null;

  if (audience === "analyst") {
    return (
      <div className="space-y-3">
        {noComment}
        <ReportBody report={report} />
      </div>
    );
  }

  // Günlük görünüm ham/teknik içeriği göstermez.
  return (
    <div className="space-y-3">
      <p
        role="status"
        data-testid="report-plain-unavailable"
        className="rounded-md border border-surface-border bg-surface-raised px-4 py-3 text-sm text-slate-300"
      >
        Bu rapor yalnızca teknik biçimde kaydedilmiş; sade bir özet gösterilemiyor. Sonucu
        anlaşılır biçimde görmek için IOC'yi Analiz sayfasında yeniden analiz edebilirsiniz.
      </p>
      {noComment}
    </div>
  );
}

export function ReportPage() {
  const { reportId } = useParams<{ reportId: string }>();
  const { data, error, loading, reload } = useQuery(
    (signal) => getReport(reportId ?? "", signal),
    [reportId],
  );
  const created = formatTimestamp(data?.created_at);

  return (
    <div className="space-y-4">
      <div>
        <p className="text-[11px] font-semibold uppercase tracking-wider text-indigo-300">IOC raporu</p>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Rapor</h1>
        {created ? (
          <p className="mt-1 text-xs text-slate-400">Kaydedilme zamanı: {created}</p>
        ) : null}
        <p className="mt-1 break-all font-mono text-xs text-slate-500">
          {reportId}
        </p>
      </div>

      {loading ? <LoadingState label="Rapor yükleniyor…" /> : null}
      {error ? <ErrorState message={error} onRetry={reload} /> : null}
      {data ? <ReportContent report={data} /> : null}
    </div>
  );
}
