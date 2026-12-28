/**
 * Missing provider answers of one result ("VirusTotal bekleniyor" /
 * "VirusTotal tamamlanamadı"). With `onComplete` (single analysis) it offers
 * "Eksikleri tamamla": the same request again with `use_cache: true`, enabled
 * once the server's wait is over. A failed provider is not completed that
 * way; the notice says a fresh analysis (cache off) costs a quota unit.
 */
import { useEffect } from "react";

import { useCountdown } from "@/hooks/useCountdown";
import { formatDuration, providerReason, rowCompletion } from "@/lib/completion";
import type { CompletionDTO } from "@/types/api";

interface CompletionNoticeProps {
  completion: CompletionDTO | null | undefined;
  /** Single analysis: send the request again to complete what is missing. */
  onComplete?: () => void;
  completing?: boolean;
  /** Why the last completion request failed. */
  error?: string | null;
}

function capitalize(text: string): string {
  return text.charAt(0).toLocaleUpperCase("tr-TR") + text.slice(1);
}

export function CompletionNotice({ completion, onComplete, completing = false, error = null }: CompletionNoticeProps) {
  const view = rowCompletion({ completion });
  const wait = completion?.state === "pending" ? Math.max(0, completion.retry_after_seconds ?? 0) : 0;
  const countdown = useCountdown(wait);
  const { start } = countdown;
  useEffect(() => start(wait), [completion, wait, start]);

  if (view.kind === "complete") return null;
  const pending = view.state === "pending";
  const canComplete = Boolean(onComplete) && completion?.state === "pending" && view.retryable;
  const waiting = countdown.remaining > 0;
  const providers = completion?.providers ?? [];
  // The headline names the sources; this line says why (with the name only when several are missing).
  const why =
    providers.length === 1
      ? capitalize(providerReason(providers[0]))
      : providers.map((p) => `${p.name}: ${providerReason(p)}`).join(" · ");
  const quotaOnly = view.monthlyQuotaOnly;
  const notRetryable = completion?.state === "pending" && !view.retryable;

  return (
    <section
      data-testid="completion-notice"
      aria-label="Eksik kaynaklar"
      className={`flex flex-col gap-3 rounded-xl border px-4 py-3 text-[13px] sm:flex-row sm:items-start ${
        quotaOnly
          ? "border-slate-400/25 bg-white/[0.03]"
          : pending
            ? "border-indigo-400/30 bg-indigo-500/[0.07]"
            : "border-amber-400/35 bg-amber-500/[0.07]"
      }`}
    >
      <div className="min-w-0 flex-1 space-y-1">
        <p className={`font-semibold ${quotaOnly ? "text-slate-100" : pending ? "text-indigo-100" : "text-amber-100"}`}>{view.notes.join(" · ")}</p>
        {quotaOnly ? null : (
          <p className="text-slate-300">
            {why}.{notRetryable ? " Önbellek kapalı; sonradan tamamlanamaz." : ""}
          </p>
        )}
        <p className="text-slate-400">
          {view.kind === "primary"
            ? "Sonuç şimdilik yanıt veren kaynaklara dayanıyor; düşük skor güvenli olduğu anlamına gelmez."
            : "Karar yanıt veren kaynaklara dayanıyor; eksik kaynak yalnızca ek bilgi sağlar."}
        </p>
        {!pending ? (
          <p className="text-slate-400">
            {quotaOnly ? "Kota yenilendikten sonra yeniden" : "Yeniden"} analiz için Seçenekler’de “Cache kullan”ı kapatın; bu analiz IOC kotanızdan düşer.
          </p>
        ) : null}
        {pending && view.dailyQuota && waiting ? (
          <p className="text-slate-400">Yaklaşık {formatDuration(countdown.remaining)} sonra yeniden denenebilir.</p>
        ) : null}
        {error ? (
          <p role="alert" className="text-risk-high">
            {error}
          </p>
        ) : null}
      </div>
      {canComplete ? (
        <button
          type="button"
          onClick={onComplete}
          disabled={completing || waiting}
          className="self-start rounded-lg border border-indigo-400/45 bg-indigo-500/[0.14] px-3 py-1.5 text-xs font-semibold text-indigo-100 transition hover:bg-indigo-500/25 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {completing
            ? "Tamamlanıyor…"
            : waiting && !view.dailyQuota
              ? `Eksikleri tamamla (${formatDuration(countdown.remaining)})`
              : "Eksikleri tamamla"}
        </button>
      ) : null}
    </section>
  );
}
