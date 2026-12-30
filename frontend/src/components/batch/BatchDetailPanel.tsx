import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";

import { AiCommentCard } from "@/components/ai/AiCommentCard";
import type { ReportAudience } from "@/components/report/reportAudience";
import { ReportView } from "@/components/report/ReportView";
import { CompletionNotice } from "@/components/result/CompletionNotice";
import type { AiComments } from "@/hooks/useAiComments";
import { revealInvisible } from "@/lib/safeRender";
import type { EnrichmentDTO } from "@/types/api";

interface BatchDetailPanelProps {
  result: EnrichmentDTO;
  audience: ReportAudience;
  isAdmin: boolean;
  accountRoleLabel?: string | null;
  onClose: () => void;
  /**
   * Seçilen IOC için kalıcı rapor oluşturur ve rapor id'sini döner. Hata
   * fırlatırsa mesajı panelde gösterilir.
   */
  onSave: (ioc: string) => Promise<string | null>;
  /** The page's AI comments; `result` already carries its own. */
  comments?: AiComments;
}

type SaveState =
  | { kind: "idle" }
  | { kind: "saving" }
  | { kind: "saved"; reportId: string }
  | { kind: "failed"; message: string };

function errorText(err: unknown): string {
  return err instanceof Error && err.message ? err.message : "Rapor kaydedilemedi.";
}

/**
 * Toplu analizde seçilen tek bir IOC'nin detaylı raporu.
 *
 * Rapor içeriği batch yanıtındaki DTO'dan gelir (ek istek yok); detay
 * seviyesini sunucu role göre belirler (`meta.audience`). Her analiz raporunu
 * kendisi kaydeder; "Raporu kaydet" yalnızca kaydedilememişse görünür ve yeni
 * bir analiz yapar.
 */
export function BatchDetailPanel({
  result,
  audience,
  isAdmin,
  accountRoleLabel,
  onClose,
  onSave,
  comments,
}: BatchDetailPanelProps) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [save, setSave] = useState<SaveState>(
    result.report_id ? { kind: "saved", reportId: result.report_id } : { kind: "idle" },
  );

  const { ioc, report_id: reportId } = result;
  useEffect(() => {
    setSave(reportId ? { kind: "saved", reportId } : { kind: "idle" });
  }, [ioc, reportId]);

  // A new selection moves focus to the panel so keyboard and screen-reader
  // users land on the report they asked for. An update of the same row (a
  // completed source, a comment) leaves the focus where it is.
  useEffect(() => {
    const heading = headingRef.current;
    if (heading) {
      heading.focus();
      if (typeof heading.scrollIntoView === "function") {
        heading.scrollIntoView({ block: "start", behavior: "smooth" });
      }
    }
  }, [ioc]);

  async function handleSave() {
    setSave({ kind: "saving" });
    try {
      const reportId = await onSave(result.ioc);
      setSave(
        reportId
          ? { kind: "saved", reportId }
          : { kind: "failed", message: "Rapor kaydedilemedi; lütfen tekrar deneyin." },
      );
    } catch (err: unknown) {
      setSave({ kind: "failed", message: errorText(err) });
    }
  }

  const label = `${result.ioc} detaylı raporu`;

  return (
    <section
      aria-label={label}
      data-testid="batch-detail-panel"
      className="rounded-lg border border-accent/30 bg-surface p-4"
    >
      <header className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2
            ref={headingRef}
            tabIndex={-1}
            className="text-base font-semibold text-slate-100 outline-none"
          >
            Detaylı rapor
          </h2>
          <p className="mt-0.5 break-all font-mono text-sm text-slate-300">
            {revealInvisible(result.ioc)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {save.kind === "saved" ? (
            <Link
              to={`/reports/${save.reportId}`}
              className="rounded-md border border-accent/50 px-3 py-1.5 text-xs font-medium text-accent hover:bg-accent/10"
            >
              Kaydedilen raporu aç
            </Link>
          ) : (
            <button
              type="button"
              onClick={handleSave}
              disabled={save.kind === "saving"}
              className="rounded-md border border-surface-border px-3 py-1.5 text-xs font-medium text-slate-200 hover:text-white disabled:cursor-not-allowed disabled:opacity-60"
            >
              {save.kind === "saving" ? "Kaydediliyor…" : "Raporu kaydet"}
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-surface-border px-3 py-1.5 text-xs font-medium text-slate-400 hover:text-slate-200"
          >
            Kapat
          </button>
        </div>
      </header>

      {save.kind !== "saved" ? (
        <p className="mb-3 text-xs text-slate-300">
          Bu sonucun raporu kaydedilemedi. “Raporu kaydet” yeni bir analiz yapar: provider kotası harcayabilir ve
          sonuç değişebilir.
        </p>
      ) : null}
      {save.kind === "failed" ? (
        <p role="alert" className="mb-3 text-xs text-risk-critical">
          {save.message}
        </p>
      ) : null}

      <div className="mb-3">
        <CompletionNotice completion={result.completion} />
      </div>
      {comments?.enabled ? (
        <div className="mb-3">
          <AiCommentCard comments={comments} reportId={result.report_id} result={result} />
        </div>
      ) : null}

      <ReportView
        result={result}
        audience={audience}
        accountRoleLabel={accountRoleLabel}
        isAdmin={isAdmin}
      />
    </section>
  );
}
