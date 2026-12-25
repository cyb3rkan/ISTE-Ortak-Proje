import { Link } from "react-router";

import { ErrorState } from "@/components/common/ErrorState";
import { Icon } from "@/components/common/Icon";
import type { IconName } from "@/components/common/Icon";
import { SkeletonBar } from "@/components/common/LoadingState";
import { useCommandPalette } from "@/components/command/CommandPalette";
import { RoleSections } from "@/components/dashboard/RoleSections";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { useHealth } from "@/hooks/useHealth";

const QUICK_ACTIONS: ReadonlyArray<{ to: string; title: string; description: string; icon: IconName }> = [
  {
    to: "/analyze",
    title: "Tekli IOC analizi",
    description: "Tek bir indicator için tüm provider'lar üzerinden enrichment yapın.",
    icon: "search",
  },
  {
    to: "/analyze/batch",
    title: "Toplu analiz",
    description: "Aynı anda 50 adede kadar indicator için enrichment yapın.",
    icon: "batch",
  },
  {
    to: "/providers",
    title: "Provider durumu",
    description: "Hangi threat-intel provider'larının yapılandırıldığını kontrol edin.",
    icon: "providers",
  },
  {
    to: "/cache",
    title: "Cache istatistikleri",
    description: "Enrichment cache istatistiklerini inceleyin.",
    icon: "cache",
  },
];

function Tile({ label, icon, children }: { label: string; icon: IconName; children: React.ReactNode }) {
  return (
    <section className="glass p-4" aria-label={label}>
      <p className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        <Icon name={icon} className="h-4 w-4 text-indigo-300" />
        {label}
      </p>
      <div className="mt-3">{children}</div>
    </section>
  );
}

export function DashboardPage() {
  const { data, error, loading, reload } = useHealth();
  const palette = useCommandPalette();

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      {/* Search-first hero (design D). */}
      <section className="pt-4 text-center sm:pt-10">
        <h1 className="text-3xl font-semibold tracking-tight text-slate-50 sm:text-4xl">
          Bir göstergeyi araştırın
        </h1>
        <p className="mx-auto mt-2 max-w-xl text-sm text-slate-400">
          IP, domain, URL, hash veya e-posta girin; doğrulanmış provider'larınız ve AI analistiyle
          saniyeler içinde bir karar alın.
        </p>
        <button
          type="button"
          onClick={palette.open}
          aria-label="IOC ara (Ctrl K)"
          className="gradient-border mx-auto mt-6 flex w-full max-w-2xl items-center gap-3 rounded-2xl bg-[linear-gradient(180deg,rgb(50_50_100/0.42),rgb(24_24_50/0.3))] px-5 py-4 text-left shadow-[0_0_0_6px_rgb(99_102_241/0.08),0_14px_40px_rgb(0_0_0/0.35)] transition hover:shadow-[0_0_0_6px_rgb(99_102_241/0.16),0_14px_40px_rgb(0_0_0/0.35)]"
        >
          <Icon name="search" className="h-5 w-5 text-indigo-300" />
          <span className="flex-1 text-[15px] text-slate-400">8.8.8.8 · evil.example.com · https://… · hash · user@host</span>
          <span className="kbd hidden sm:inline-flex">Ctrl K</span>
        </button>
      </section>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <Tile label="Backend" icon="dashboard">
          {loading ? (
            <SkeletonBar className="h-6 w-32" />
          ) : error ? (
            <ErrorState message={error} onRetry={reload} />
          ) : data ? (
            <StatusBadge tone="ok" label={`Çevrimiçi · v${data.version}`} />
          ) : null}
        </Tile>
        <Tile label="Yapılandırılmış provider'lar" icon="providers">
          {loading ? (
            <SkeletonBar className="h-8 w-16" />
          ) : (
            <p className="font-mono text-3xl font-bold text-grad-indigo">
              {data?.providers_configured ?? "—"}
            </p>
          )}
          <Link to="/providers" className="mt-1 inline-block text-xs text-indigo-300 hover:underline">
            Provider'ları görüntüle →
          </Link>
        </Tile>
        <Tile label="AI analist" icon="sparkles">
          {loading ? (
            <SkeletonBar className="h-6 w-24" />
          ) : (
            <StatusBadge
              tone={data?.ai_enabled ? "ok" : "neutral"}
              label={data?.ai_enabled ? "AI etkin" : "AI devre dışı"}
            />
          )}
        </Tile>
      </div>

      {/* What each role needs most (everyday: recent analyses; SOC: attention; admin: + requests). */}
      <RoleSections />

      <section aria-label="Hızlı işlemler" className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        {QUICK_ACTIONS.map((action) => (
          <Link key={action.to} to={action.to} className="glass group flex items-start gap-3 p-4 transition hover:brightness-125">
            <span className="grid h-9 w-9 shrink-0 place-items-center rounded-xl bg-indigo-500/15 text-indigo-200">
              <Icon name={action.icon} className="h-[18px] w-[18px]" />
            </span>
            <span>
              <span className="block text-sm font-medium text-slate-100">{action.title}</span>
              <span className="mt-0.5 block text-xs text-slate-400">{action.description}</span>
            </span>
          </Link>
        ))}
      </section>
    </div>
  );
}
