/**
 * "Yapay zekâ yorumu al": the control of one saved report. It says how many
 * rights are left, why the button is off and what went wrong; the comment
 * itself is shown by the report. Not rendered for accounts that cannot ask.
 */
import { useEffect, useId } from "react";

import { Icon } from "@/components/common/Icon";
import { useCountdown } from "@/hooks/useCountdown";
import type { AiComments } from "@/hooks/useAiComments";
import { formatDuration } from "@/lib/completion";
import { resetText } from "@/lib/resetTime";
import type { EnrichmentDTO } from "@/types/api";

interface AiCommentCardProps {
  comments: AiComments;
  reportId: string | null | undefined;
  /** The result as shown, i.e. with its comment applied. */
  result: Pick<EnrichmentDTO, "ai_analysis" | "risk" | "completion">;
}

/** Why the button is off; null when it can be used. */
function blockedReason(comments: AiComments, reportId: string | null | undefined, result: AiCommentCardProps["result"]): string | null {
  const { quota, available, serverLimit } = comments;
  const renew = resetText(quota?.resets_at);
  const renews = renew ? ` Haklar ${renew} yenilenir.` : "";
  if (!reportId) return "Bu sonucun raporu kaydedilemediği için yorum alınamıyor.";
  if (result.risk.evidence_status === "insufficient_data") return "Raporda yorumlanacak provider verisi yok.";
  if (!available) return `Yapay zekâ yorumu şu anda kapalı.${renews}`;
  if (quota && quota.remaining <= 0) return `Bugünkü yorum hakkınız doldu.${renews}`;
  if (serverLimit) return `Sunucunun bugünkü yorum hakkı doldu; sizin hakkınız azalmadı.${renews}`;
  return null;
}

export function AiCommentCard({ comments, reportId, result }: AiCommentCardProps) {
  const hintId = useId();
  const entry = comments.entry(reportId);
  const retryAt = entry?.kind === "error" ? entry.retryAt : null;
  const { remaining: wait, start } = useCountdown();
  useEffect(() => start(retryAt === null ? 0 : (retryAt - Date.now()) / 1000), [retryAt, start]);

  if (!comments.enabled) return null;

  const written = result.ai_analysis?.source === "ai";
  const writing = entry?.kind === "writing";
  const blocked = written ? null : blockedReason(comments, reportId, result);
  const failed = entry?.kind === "error" && !written ? entry : null;
  // A page-wide refusal reads from the page-wide state, so it goes away when the rights renew.
  const alert = failed ? (failed.global && comments.quota ? blocked : failed.text) : null;
  const off = writing || blocked !== null || wait > 0 || failed?.final === true;
  const { quota } = comments;
  const incomplete = result.completion?.state === "pending" && result.completion.retryable !== false;

  return (
    <section
      aria-label="Yapay zekâ yorumu"
      data-testid="ai-comment"
      data-state={written ? "written" : writing ? "writing" : alert ? "error" : "ready"}
      className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-xl border border-indigo-400/25 bg-indigo-500/[0.06] px-4 py-3 text-[13px]"
    >
      <Icon name="sparkles" className="h-4 w-4 shrink-0 text-indigo-300" />
      <div className="min-w-0 flex-1 basis-56 space-y-1">
        <div role="status" className="space-y-1 text-slate-200">
          {written ? (
            <p>
              <span className="mr-2 rounded-sm border border-accent/40 bg-accent/10 px-2 py-0.5 text-xs font-medium text-accent">
                Yapay zekâ
              </span>
              Yorum yazıldı ve kural tabanlı metnin yerini aldı. Skor ve seviye değişmedi.
            </p>
          ) : writing ? (
            <p>Yorum hazırlanıyor… Bir dakika kadar sürebilir.</p>
          ) : (
            <p>Şu an kural tabanlı özet gösteriliyor.</p>
          )}
          {written && entry?.kind === "done" && !entry.saved ? (
            <p className="text-amber-200">
              Yorum rapora kaydedilemedi; yalnızca bu sayfada görünür, sayfadan çıkınca kaybolur.
            </p>
          ) : null}
        </div>
        {alert ? (
          <p role="alert" className="text-red-200">
            {alert}
          </p>
        ) : null}
        {!written ? (
          <div id={hintId} className="space-y-1 text-xs text-slate-300">
            {blocked && blocked !== alert ? <p className="text-amber-200">{blocked}</p> : null}
            {!blocked && incomplete ? (
              <p>Eksik kaynaklar tamamlanınca yeni rapor oluşur; şimdi alınan yorum ona taşınmaz.</p>
            ) : null}
          </div>
        ) : null}
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        {quota ? (
          <span data-testid="ai-quota" className="text-xs tabular-nums text-slate-300">
            Bugün {quota.remaining}/{quota.limit} hak kaldı
          </span>
        ) : null}
        {!written ? (
          <button
            type="button"
            // Not `disabled` while it writes: the keyboard focus stays here.
            disabled={off && !writing}
            aria-disabled={writing || undefined}
            aria-describedby={hintId}
            onClick={() => {
              if (!off && reportId) comments.request(reportId);
            }}
            className="min-h-9 rounded-lg border border-indigo-400/45 bg-indigo-500/[0.18] px-3 py-1.5 text-xs font-semibold text-indigo-100 transition hover:bg-indigo-500/30 disabled:cursor-not-allowed disabled:opacity-60 aria-disabled:cursor-progress"
          >
            {writing
              ? "Hazırlanıyor…"
              : wait > 0
                ? `Yeniden dene (${formatDuration(wait)})`
                : alert && !failed?.final && !failed?.global
                  ? "Yeniden dene"
                  : "Yapay zekâ yorumu al"}
          </button>
        ) : null}
      </div>
    </section>
  );
}
