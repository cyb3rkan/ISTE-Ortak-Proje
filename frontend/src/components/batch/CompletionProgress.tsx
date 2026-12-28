/**
 * Progress of the completion loop on the batch page: "32 / 50 tamamlandı",
 * the remaining time, the next request and "Durdur" / "Devam et".
 *
 * Totals come from the whole list (a response covers only the IOCs it was
 * sent). The countdown ticks once a second but sits outside any live region;
 * screen readers hear the progress only when a row completes or the loop ends.
 */
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";

import type { CompletionState } from "@/hooks/useBatchCompletion";
import { MAX_BUSY_IN_A_ROW, formatDuration, isCompletable, listProgress, remainingSeconds } from "@/lib/completion";
import type { EnrichmentDTO } from "@/types/api";

interface CompletionProgressProps {
  results: readonly EnrichmentDTO[];
  /** IOC → busy answers in a row ("sırada bekliyor"); a row may exist or not yet. */
  queued?: ReadonlyMap<string, number>;
  state: CompletionState;
  /** VirusTotal's requests per minute; the server's batch size when unknown. */
  rpm: number | null;
  onStop: () => void;
  onResume: () => void;
}

const BUTTON =
  "rounded-lg border px-3 py-1.5 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-400/60";

/** Current time, refreshed every second while `active`. */
function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
  return now;
}

export function CompletionProgress({ results, queued = new Map(), state, rpm, onStop, onResume }: CompletionProgressProps) {
  const rows = listProgress(results);
  const rowIocs = new Set(results.map((r) => r.ioc));
  // A queued IOC without a row yet counts as pending in the totals.
  const rowless = [...queued.keys()].filter((ioc) => !rowIocs.has(ioc));
  const p = { ...rows, total: rows.total + rowless.length, pending: rows.pending + rowless.length };
  // Busy MAX_BUSY_IN_A_ROW times in a row: left to the user's "Yeniden dene".
  const held = new Set([...queued].filter(([, n]) => n >= MAX_BUSY_IN_A_ROW).map(([ioc]) => ioc));
  const waitingInQueue = [...queued.values()].filter((n) => n > 0 && n < MAX_BUSY_IN_A_ROW).length;
  const completable =
    results.filter((r) => isCompletable(r) && !held.has(r.ioc)).length + rowless.filter((ioc) => !held.has(ioc)).length;
  const running = state.phase === "waiting" || state.phase === "sending";
  const now = useNow(state.phase === "waiting");
  const dailyQuota = completable > 0 && (p.dailyQuota > 0 || state.dailyQuota);
  const waitSeconds = state.phase === "waiting" && state.nextAt !== null ? Math.max(0, Math.ceil((state.nextAt - now) / 1000)) : 0;
  const remaining = remainingSeconds({
    pending: completable,
    waitSeconds,
    batchSize: state.batchSize,
    rpm: rpm ?? state.batchSize,
    vtPending: p.vtPending,
  });
  const progressText = `${p.done} / ${p.total} tamamlandı`;
  const failedText = p.failed > 0 ? ` · ${p.failed} tamamlanamadı` : "";
  const stuck = state.phase === "done" ? completable : 0;

  // Live region: the count when a row completes, then how the loop ended.
  const [announcement, setAnnouncement] = useState("");
  const seen = useRef({ done: p.done, failed: p.failed });
  useEffect(() => {
    if (seen.current.done === p.done && seen.current.failed === p.failed) return;
    seen.current = { done: p.done, failed: p.failed };
    setAnnouncement(`${p.done} / ${p.total} tamamlandı${p.failed > 0 ? `, ${p.failed} tamamlanamadı` : ""}.`);
  }, [p.done, p.failed, p.total]);
  useEffect(() => {
    if (state.phase === "done") setAnnouncement(`${progressText}${failedText}. Tamamlama bitti.`);
    if (state.phase === "paused") setAnnouncement("Tamamlama durduruldu.");
    // The stop reason is an alert of its own.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.phase]);

  const processed = p.total > 0 ? ((p.done + p.failed) / p.total) * 100 : 0;
  const donePart = p.total > 0 ? (p.done / p.total) * 100 : 0;

  let status: ReactNode;
  if (running && dailyQuota) {
    status = (
      <p className="text-sm text-amber-200">
        VirusTotal günlük kota dolmuş olabilir; kota yenilenince kendiliğinden sürecek.
      </p>
    );
  } else if (running) {
    status = (
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-slate-300">
        <span>
          Kalan süre: <span className="font-semibold text-slate-100">~{formatDuration(remaining)}</span>
        </span>
        <span data-testid="completion-next" className="text-slate-400">
          {state.phase === "sending" ? "İstek gönderiliyor…" : `Sonraki istek: ${formatDuration(waitSeconds)}`}
        </span>
      </p>
    );
  } else if (state.phase === "paused") {
    status = <p className="text-sm text-slate-300">Tamamlama durduruldu. {completable} satır bekliyor.</p>;
  } else if (state.phase === "stopped") {
    status = (
      <p role="alert" className="text-sm text-risk-high">
        Tamamlama durdu: {state.reason}
      </p>
    );
  } else if (state.phase === "done" && stuck === 0 && p.failed === 0 && held.size === 0) {
    status = <p className="text-sm text-green-300">{p.monthlyQuota > 0 ? "Tamamlanabilecek sonuçların tümü tamamlandı." : "Tüm eksik sonuçlar tamamlandı."}</p>;
  } else if (state.phase === "done" && stuck === 0 && p.failed === 0) {
    status = <p className="text-sm text-slate-300">Otomatik tamamlama bitti; sırada kalan IOC'ler elle denenebilir.</p>;
  } else if (state.phase === "done") {
    status = (
      <p className="text-sm text-amber-200">
        Tamamlama bitti; {p.failed + stuck} satır tamamlanamadı. Bu satırları “Cache kullan” kapalıyken yeniden analiz
        edebilirsiniz (kotadan düşer).
      </p>
    );
  } else if (p.notRetryable > 0) {
    status = (
      <p className="text-sm text-amber-200">
        Önbellek kapalı olduğu için {p.notRetryable} satırın eksikleri sonradan tamamlanamaz.
      </p>
    );
  } else {
    status = <p className="text-sm text-amber-200">{p.failed} satırda eksik sonuç tamamlanamadı.</p>;
  }

  const canResume = (state.phase === "paused" || state.phase === "stopped" || (state.phase === "done" && stuck > 0)) && completable > 0;

  return (
    <section
      data-testid="completion-progress"
      aria-labelledby="completion-progress-title"
      className="glass space-y-3 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <h2 id="completion-progress-title" className="text-sm font-semibold text-slate-100">
            Eksik sonuçlar
          </h2>
          <p className="mt-0.5 text-sm text-slate-300">
            <span className="font-mono font-semibold text-slate-100">{progressText}</span>
            {failedText ? <span className="text-amber-200">{failedText}</span> : null}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {running ? (
            <button
              type="button"
              onClick={onStop}
              className={`${BUTTON} border-white/15 bg-white/[0.04] text-slate-200 hover:border-red-400/50 hover:text-red-100`}
            >
              Durdur
            </button>
          ) : null}
          {canResume ? (
            <button
              type="button"
              onClick={onResume}
              className={`${BUTTON} border-indigo-400/45 bg-indigo-500/[0.14] text-indigo-100 hover:bg-indigo-500/25`}
            >
              Devam et
            </button>
          ) : null}
        </div>
      </div>

      <div
        role="progressbar"
        aria-label="Tamamlanan satırlar"
        aria-valuemin={0}
        aria-valuemax={p.total}
        aria-valuenow={p.done}
        aria-valuetext={`${progressText}${failedText}`}
        className="flex h-2 overflow-hidden rounded-full bg-white/10"
      >
        <span
          data-part="done"
          className="block h-full bg-[linear-gradient(90deg,#6366f1,#22d3ee)] transition-[width] duration-500 motion-reduce:transition-none"
          style={{ width: `${donePart}%` }}
        />
        <span
          data-part="failed"
          className="block h-full bg-amber-400/70 transition-[width] duration-500 motion-reduce:transition-none"
          style={{ width: `${processed - donePart}%` }}
        />
      </div>

      {status}
      {state.note && running ? <p className="text-xs text-slate-400">{state.note}</p> : null}
      {waitingInQueue > 0 ? (
        <p className="text-xs text-slate-400">
          {waitingInQueue} IOC sırada bekliyor: aynı IOC başka bir istekte (ör. başka bir sekmede) sorgulanıyor; sıradaki
          istekle yeniden gönderilecek.
        </p>
      ) : null}
      {held.size > 0 ? (
        <p className="text-xs text-amber-200">
          {held.size} IOC üst üste {MAX_BUSY_IN_A_ROW} kez sırada kaldı; otomatik olarak gönderilmiyor. Tablodaki “Yeniden
          dene” ile elle deneyebilirsiniz.
        </p>
      ) : null}

      <p data-testid="completion-live" aria-live="polite" className="sr-only">
        {announcement}
      </p>
    </section>
  );
}
