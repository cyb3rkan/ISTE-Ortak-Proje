import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router";

import { useAuth } from "@/auth/useAuth";
import { RecentAnalysesCard } from "@/components/analyze/RecentAnalysesCard";
import { RiskGuideCard } from "@/components/analyze/RiskGuideCard";
import { SourcesCard } from "@/components/analyze/SourcesCard";
import { Card } from "@/components/common/Card";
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
        level: data.risk.level,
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

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">IOC Analizi</h1>
          <p className="mt-1 text-sm text-slate-400">
            Threat intelligence enrichment için tek bir indicator gönderin.
          </p>
        </div>
        <Link to="/analyze/batch" className="text-sm text-indigo-300 hover:text-indigo-200 hover:underline">
          Toplu analiz →
        </Link>
      </div>

      <Card title="Yeni Analiz">
        <div className="space-y-3">
          <ProviderKeyGate status={keyStatus} />
          <EnrichForm
            key={prefill.key}
            initialIoc={prefill.ioc}
            onSubmit={run}
            submitting={loading}
            disabled={!keyStatus.canAnalyze}
            disabledReasonId={PROVIDER_KEY_GATE_ID}
            onIocChange={handleIocChange}
          />
        </div>
      </Card>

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
