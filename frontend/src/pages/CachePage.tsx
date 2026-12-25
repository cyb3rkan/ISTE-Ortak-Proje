import { useState } from "react";

import { useAuth } from "@/auth/useAuth";
import { AdminCacheClear } from "@/components/cache/AdminCacheClear";
import { CacheTiles, HowItWorks, RefreshList, RefreshWindow, SessionCacheCard } from "@/components/cache/CacheSections";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { useReportSession } from "@/components/report/useReportAudience";
import { useCacheStats } from "@/hooks/useCacheStats";
import { forgetCachedEntries, readAnalysisLog } from "@/lib/analysisLog";

export function CachePage() {
  const { data, error, loading, reload } = useCacheStats();
  const { isAdmin } = useReportSession();
  const { user } = useAuth();
  const owner = user?.username ?? "local";
  // This tab's analyses (sessionStorage); read once — the page shows a snapshot.
  const [log, setLog] = useState(() => readAnalysisLog(owner));
  const [now] = useState(() => Date.now());
  const ttl = data?.ttl_hours ?? null;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Cache</h1>
        <p className="mt-1 text-sm text-slate-400">
          Analiz sonuçlarının ne kadar süre saklandığı, sana ne kazandırdığı ve ne zaman tazeleneceği.
        </p>
      </div>

      {loading ? <LoadingState label="Cache istatistikleri yükleniyor…" /> : null}
      {error ? <ErrorState message={error} onRetry={reload} /> : null}

      {data ? (
        <>
          <CacheTiles stats={data} />
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
            <HowItWorks ttlHours={ttl} />
            <SessionCacheCard log={log} />
          </div>
          <RefreshWindow entries={log.entries} ttlHours={ttl} now={now} />
          <RefreshList entries={log.entries} ttlHours={ttl} now={now} />
          {isAdmin ? (
            <AdminCacheClear
              entries={data.entries}
              onCleared={() => {
                setLog(forgetCachedEntries(owner));
                reload();
              }}
            />
          ) : null}
        </>
      ) : null}
    </div>
  );
}
