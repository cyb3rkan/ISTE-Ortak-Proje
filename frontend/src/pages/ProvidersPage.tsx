import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { ActiveSourcesSummary } from "@/components/providers/ActiveSourcesSummary";
import { ProviderStatusGrid } from "@/components/providers/ProviderStatusGrid";
import { WeightDonut } from "@/components/providers/WeightDonut";
import { useOwnProviderKeys } from "@/hooks/useOwnProviderKeys";
import { useProviders } from "@/hooks/useProviders";

export function ProvidersPage() {
  const { data, error, loading, reload } = useProviders();
  const keys = useOwnProviderKeys();

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">Provider'lar</h1>
          <p className="mt-1 text-sm text-slate-400">
            Kaynakların neyi kontrol ettiği, genel skordaki katsayıları ve senin durumun.
          </p>
        </div>
        {data ? (
          <StatusBadge
            tone={data.ai_enabled ? "ok" : "neutral"}
            label={data.ai_enabled ? "AI etkin" : "AI devre dışı"}
          />
        ) : null}
      </div>

      {loading ? <LoadingState label="Provider'lar yükleniyor…" /> : null}
      {error ? <ErrorState message={error} onRetry={reload} /> : null}

      {data && data.providers.length === 0 ? (
        <EmptyState title="Backend tarafından bildirilen provider bulunamadı." />
      ) : null}

      {data && data.providers.length > 0 ? (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
            <section aria-label="Skor katsayıları" className="glass p-5">
              <WeightDonut />
            </section>
            <section aria-label="Aktif kaynaklar" className="glass p-5">
              <ActiveSourcesSummary providers={data.providers} keys={keys} />
            </section>
          </div>
          <ProviderStatusGrid providers={data.providers} keys={keys} />
        </>
      ) : null}
    </div>
  );
}
