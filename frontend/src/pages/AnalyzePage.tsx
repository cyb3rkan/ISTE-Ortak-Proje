import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router";

import { useAuth } from "@/auth/useAuth";
import { RecentAnalysesCard } from "@/components/analyze/RecentAnalysesCard";
import { RiskGuideCard } from "@/components/analyze/RiskGuideCard";
import { SourcesCard } from "@/components/analyze/SourcesCard";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import type { AnalyzeIntent } from "@/components/command/CommandPalette";
import { EnrichForm } from "@/components/enrich/EnrichForm";
import { PROVIDER_KEY_GATE_ID, ProviderKeyGate } from "@/components/providerKeys/ProviderKeyGate";
import { useReportSession } from "@/components/report/useReportAudience";
import { ResultWorkspace } from "@/components/result/ResultWorkspace";
import { useEnrich } from "@/hooks/useEnrich";
import { useProviderKeyStatus } from "@/hooks/useProviderKeyStatus";
import { detectIocKind, groupOf } from "@/lib/iocKind";
import type { IocGroup } from "@/lib/iocKind";
import { logAnalyses } from "@/lib/analysisLog";
import { clearRecent, pushRecent, readRecent } from "@/lib/recentAnalyses";
import { verdictLevel } from "@/lib/verdict";

function readIntent(state: unknown): AnalyzeIntent | null {
  const intent = (state as { intent?: Partial<AnalyzeIntent> } | null)?.intent;
  return intent && typeof intent.ioc === "string" && intent.ioc.trim() && intent.autorun === true
    ? { ioc: intent.ioc.trim(), autorun: true }
    : null;
}

/** Group of a typed indicator, or `null` when it is not recognised. */
function groupFor(value: string): IocGroup | null {
  const kind = detectIocKind(value);
  return kind ? groupOf(kind) : null;
}

export function AnalyzePage() {
  const { data, error, loading, run } = useEnrich();
  const { audience, accountRoleLabel, isAdmin } = useReportSession();
  const keyStatus = useProviderKeyStatus();
  const location = useLocation();
  const navigate = useNavigate();

  // An analysis asked for from the command palette. It is consumed once:
  // StrictMode re-runs effects, and a second request would spend another
  // IOC unit of the user's quota.
  const intent = readIntent(location.state);
  const consumed = useRef<string | null>(null);
  const [prefill, setPrefill] = useState(() => ({ ioc: intent?.ioc ?? "", key: location.key }));

  // Empty-state cards: the sources card follows the typed indicator's type.
  const [group, setGroup] = useState<IocGroup>(() => groupFor(intent?.ioc ?? "") ?? "ip");
  const handleIocChange = useCallback((value: string) => {
    const next = groupFor(value);
    if (next) setGroup(next);
  }, []);

  // "Son analizlerim": this tab only, per user (lib/recentAnalyses).
  const { user } = useAuth();
  const owner = user?.username ?? "local";
  const [recent, setRecent] = useState(() => readRecent(owner));
  useEffect(() => setRecent(readRecent(owner)), [owner]);
  // Each result is recorded once (StrictMode runs effects twice in development).
  const recorded = useRef<unknown>(null);
  useEffect(() => {
    if (!data || recorded.current === data) return;
    recorded.current = data;
    logAnalyses(owner, [data]); // Cache page: this tab's hit rate and refresh times
    setRecent(
      pushRecent(owner, {
        ioc: data.ioc,
        iocType: data.ioc_type,
        level: verdictLevel(data.risk),
        score: data.risk.score,
        at: Date.now(),
      }),
    );
  }, [data, owner]);

  const openRecent = (ioc: string) => {
    if (!keyStatus.canAnalyze || loading) return; // the server would refuse it anyway
    setPrefill({ ioc, key: `recent-${Date.now()}` });
    handleIocChange(ioc);
    void run({ ioc, ioc_type: "auto", use_cache: true });
  };

  useEffect(() => {
    if (!intent || consumed.current === location.key) return;
    if (keyStatus.state.kind === "checking") return; // wait for the gate
    consumed.current = location.key;
    setPrefill({ ioc: intent.ioc, key: location.key });
    handleIocChange(intent.ioc);
    if (keyStatus.canAnalyze) {
      void run({ ioc: intent.ioc, ioc_type: "auto", use_cache: true });
    }
    // Forget the intent so a reload or "back" does not run it again.
    navigate(".", { replace: true, state: null });
  }, [intent, keyStatus.state.kind, keyStatus.canAnalyze, location.key, navigate, run, handleIocChange]);

  // Once a result has been shown the form stays one search row (also while
  // the next analysis loads, so the page does not jump back and forth); the
  // same form instance keeps its input.
  const [hadResult, setHadResult] = useState(false);
  useEffect(() => {
    if (data) setHadResult(true);
  }, [data]);
  const compact = hadResult || data !== null;
  const form = (
    <EnrichForm
      key={prefill.key}
      initialIoc={prefill.ioc}
      onSubmit={run}
      submitting={loading}
      disabled={!keyStatus.canAnalyze}
      disabledReasonId={PROVIDER_KEY_GATE_ID}
      onIocChange={handleIocChange}
      compact={compact}
    />
  );

  return (
    <div className={compact ? "space-y-4" : "space-y-5"}>
      {compact ? (
        <h1 className="sr-only">IOC Analizi</h1>
      ) : (
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-slate-50">IOC Analizi</h1>
            <p className="mt-1 text-sm text-slate-400" data-testid="analyze-lead">
              {audience === "analyst"
                ? "Bir IOC girin; doğrulanmış provider key'lerinizle enrichment yapılır ve risk skoru hesaplanır."
                : "Şüphelendiğin bir IP, site adresi, bağlantı, dosya özeti (hash) ya da e-postayı gir."}
            </p>
          </div>
          <Link to="/analyze/batch" className="text-sm text-indigo-300 hover:text-indigo-200 hover:underline">
            Toplu analiz →
          </Link>
        </div>
      )}

      {/* One stable tree for both modes: the form keeps its state when it shrinks. */}
      <section className={compact ? undefined : "glass"} aria-label="Yeni Analiz">
        {compact ? null : (
          <>
            <header className="flex items-center justify-between px-4 py-3">
              <h2 className="text-sm font-semibold text-slate-100">Yeni Analiz</h2>
            </header>
            <div className="divider-fade" aria-hidden="true" />
          </>
        )}
        <div className={compact ? "space-y-3" : "space-y-3 p-4"}>
          <ProviderKeyGate status={keyStatus} />
          {form}
        </div>
      </section>

      {loading ? <LoadingState label="Provider'lar sorgulanıyor…" /> : null}

      {error ? <ErrorState message={error} /> : null}

      {data ? (
        <ResultWorkspace result={data} audience={audience} accountRoleLabel={accountRoleLabel} isAdmin={isAdmin} />
      ) : !loading ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-[1.15fr_1fr_0.95fr]">
          <RecentAnalysesCard
            items={recent}
            onOpen={openRecent}
            onClear={() => {
              clearRecent(owner);
              setRecent([]);
            }}
            disabled={!keyStatus.canAnalyze}
          />
          <SourcesCard group={group} onGroupChange={setGroup} keyState={keyStatus.state} />
          <RiskGuideCard />
        </div>
      ) : null}
    </div>
  );
}
