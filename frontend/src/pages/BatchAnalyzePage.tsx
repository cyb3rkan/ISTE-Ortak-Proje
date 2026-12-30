import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router";

import { BatchDetailPanel } from "@/components/batch/BatchDetailPanel";
import { BatchForm } from "@/components/batch/BatchForm";
import { BatchResultsTable } from "@/components/batch/BatchResultsTable";
import { BatchSummary } from "@/components/batch/BatchSummary";
import { CompletionProgress } from "@/components/batch/CompletionProgress";
import { Card } from "@/components/common/Card";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { PROVIDER_KEY_GATE_ID, ProviderKeyGate } from "@/components/providerKeys/ProviderKeyGate";
import { useReportSession } from "@/components/report/useReportAudience";
import { useAiComments } from "@/hooks/useAiComments";
import { useBatchCompletion } from "@/hooks/useBatchCompletion";
import { useProviderUsage } from "@/hooks/useProviderUsage";
import { useEnrichBatch } from "@/hooks/useEnrichBatch";
import { useProviders } from "@/hooks/useProviders";
import { useProviderKeyStatus } from "@/hooks/useProviderKeyStatus";
import { useAuth } from "@/auth/useAuth";
import { logAnalyses } from "@/lib/analysisLog";
import type { BatchRun } from "@/lib/analysisLog";
import { describeError, enrichBatch, enrichSingle } from "@/lib/api";
import { isBusyError, listProgress, vtRequestsPerMinute } from "@/lib/completion";
import type { BatchEnrichRequest, BatchEnrichResponse } from "@/types/api";

/** A retry's results replace the retried IOCs' failures in the current view. */
function mergeRetry(
  prev: BatchEnrichResponse,
  retried: readonly string[],
  next: BatchEnrichResponse,
): BatchEnrichResponse {
  const again = new Set(retried);
  const fresh = new Set(next.results.map((r) => r.ioc));
  const results = [...prev.results.filter((r) => !fresh.has(r.ioc)), ...next.results];
  const errors = [...prev.errors.filter((e) => !again.has(e.ioc)), ...next.errors];
  return { results, errors, summary: { ...prev.summary, success: results.length, failed: errors.length } };
}

/** The progress card: something is missing, or the loop has run. */
function showProgress(view: BatchEnrichResponse, queued: number, phase: string): boolean {
  const p = listProgress(view.results);
  return p.pending + p.failed + queued > 0 || phase !== "idle";
}

/**
 * Önce kısa özet (sayılar + tablo), sonra kullanıcının seçtiği IOC'nin
 * detaylı raporu. Detay seviyesini sunucu role göre belirler; arayüz yalnızca
 * gelen görünümü gösterir.
 */
export function BatchAnalyzePage() {
  const { data, error, loading, run } = useEnrichBatch();
  const { audience, accountRoleLabel, isAdmin } = useReportSession();
  const keyStatus = useProviderKeyStatus();
  const [selectedIoc, setSelectedIoc] = useState<string | null>(null);
  const { data: providerStatus } = useProviders();
  const rpm = vtRequestsPerMinute(providerStatus);

  const { usage, reload: reloadUsage, refresh: refreshUsage } = useProviderUsage();

  const { user } = useAuth();
  const owner = user?.username ?? "local";

  // What is shown: the last batch, with completed and retried items merged in.
  const completion = useBatchCompletion(owner);
  const view = completion.view;
  const lastRequest = useRef<BatchEnrichRequest | null>(null);
  const begun = useRef<unknown>(null);
  useEffect(() => {
    if (!data || !lastRequest.current || begun.current === data) return;
    begun.current = data;
    completion.begin(lastRequest.current, data);
  }, [data, completion.begin]);
  const [retrying, setRetrying] = useState(false);
  const [retryError, setRetryError] = useState<string | null>(null);

  // The batch, each completed part and each retry (also failed ones) may have spent queries.
  useEffect(() => {
    if (view || error || retryError) reloadUsage();
  }, [view, error, retryError, reloadUsage]);
  // Only ZeroBounce knows the remaining credit; the server limits how often it is asked.
  useEffect(() => {
    if (data?.results.some((r) => r.ioc_type === "email")) refreshUsage("zerobounce", true);
  }, [data, refreshUsage]);

  // Cache page tab log: every batch is one run; its retries join it.
  const quotaRows = view ? listProgress(view.results).monthlyQuota : 0;
  const batchRun = useRef<BatchRun | null>(null);
  const recorded = useRef<unknown>(null);
  useEffect(() => {
    if (!data || recorded.current === data) return;
    recorded.current = data;
    logAnalyses(owner, data.results, batchRun.current);
  }, [data, owner]);

  const submit = useCallback(
    (payload: BatchEnrichRequest) => {
      // A new analysis ends the previous completion loop first.
      completion.reset();
      lastRequest.current = payload;
      batchRun.current = { id: `run-${Date.now().toString(36)}`, at: Date.now() };
      setRetryError(null);
      void run(payload);
    },
    [run, completion.reset],
  );

  const retry = useCallback(
    async (iocs: string[]) => {
      if (!lastRequest.current || !keyStatus.canAnalyze) return;
      setRetrying(true);
      setRetryError(null);
      try {
        const next = await enrichBatch({ ...lastRequest.current, iocs });
        logAnalyses(owner, next.results, batchRun.current);
        // busy is not a failure: those IOCs join the queue ("sırada bekliyor") instead.
        const answer = { ...next, errors: next.errors.filter((e) => !isBusyError(e)) };
        completion.update((prev) => (prev ? mergeRetry(prev, iocs, answer) : answer));
        completion.noteBusy(next);
      } catch (err: unknown) {
        setRetryError(describeError(err));
      } finally {
        setRetrying(false);
      }
    },
    [keyStatus.canAnalyze, owner, completion.update, completion.noteBusy],
  );

  // A new batch result replaces the old one: close any open detail.
  useEffect(() => {
    setSelectedIoc(null);
  }, [data]);

  // Rows, detail and exports all read the same results, with their comments applied.
  const comments = useAiComments();
  const results = useMemo(() => view?.results.map(comments.apply) ?? [], [view, comments.apply]);
  const selected = results.find((r) => r.ioc === selectedIoc) ?? null;

  // Only for a result whose report could not be saved. It is a new analysis,
  // so its result replaces the row: the report always belongs to what is shown.
  const saveReport = useCallback(async (ioc: string): Promise<string | null> => {
    try {
      const dto = await enrichSingle({ ioc, save_report_format: "json", use_cache: true });
      completion.update((prev) =>
        prev ? { ...prev, results: prev.results.map((r) => (r.ioc === ioc ? dto : r)) } : prev,
      );
      return dto.report_id ?? null;
    } catch (err: unknown) {
      throw new Error(describeError(err));
    }
  }, [completion.update]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Toplu Analiz</h1>
          <p className="mt-1 text-sm text-slate-400">
            Tek bir istekte 50 adede kadar indicator için enrichment işlemi yapın.
          </p>
        </div>
        <Link
          to="/analyze"
          className="text-sm text-accent hover:underline"
        >
          ← Tekli analiz
        </Link>
      </div>

      <ProviderKeyGate status={keyStatus} />

      <Card title="Yeni Toplu Analiz">
        <BatchForm
          onSubmit={submit}
          submitting={loading}
          blocked={!keyStatus.canAnalyze}
          blockedReasonId={PROVIDER_KEY_GATE_ID}
          keyState={keyStatus.state}
          vtRequestsPerMinute={rpm}
          usage={usage}
        />
      </Card>

      {loading ? <LoadingState label="Toplu enrichment işlemi yapılıyor…" /> : null}
      {error ? <ErrorState message={error} /> : null}

      {view ? (
        <>
          <BatchSummary summary={view.summary} results={results} />
          {showProgress(view, completion.queued.size, completion.state.phase) ? (
            <CompletionProgress
              results={view.results}
              queued={completion.queued}
              state={completion.state}
              rpm={rpm}
              onStop={completion.stop}
              onResume={completion.resume}
            />
          ) : null}
          {quotaRows > 0 ? (
            <p
              data-testid="batch-monthly-quota"
              className="rounded-xl border border-slate-400/25 bg-white/[0.03] px-3 py-2 text-xs leading-relaxed text-slate-300"
            >
              <b className="font-semibold text-slate-100">CrowdSec aylık kotası dolmuş olabilir.</b> {quotaRows} satırda
              CrowdSec yanıtı yok; diğer kaynakların sonuçları geçerlidir.
            </p>
          ) : null}
          {view.results.length > 0 ? (
            <p className="text-xs text-slate-500">
              Detaylı raporu görmek için bir sonucun yanındaki “Detay” düğmesini kullanın.
            </p>
          ) : null}
          {retryError ? <ErrorState message={retryError} /> : null}
          <BatchResultsTable
            results={results}
            selectionKey={view.results}
            errors={view.errors}
            onSelect={(r) => setSelectedIoc(r.ioc)}
            selectedIoc={selectedIoc}
            onRetry={keyStatus.canAnalyze ? (iocs) => void retry(iocs) : undefined}
            retrying={retrying}
            allowJson={audience === "analyst"}
            summary={view.summary}
            queued={completion.queued}
            onRetryQueued={keyStatus.canAnalyze ? completion.retryQueued : undefined}
          />
          {selected ? (
            <BatchDetailPanel
              result={selected}
              audience={audience}
              isAdmin={isAdmin}
              accountRoleLabel={accountRoleLabel}
              onClose={() => setSelectedIoc(null)}
              onSave={saveReport}
              comments={comments}
            />
          ) : null}
        </>
      ) : null}
    </div>
  );
}
