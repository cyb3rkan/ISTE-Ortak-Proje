/**
 * "N / M aktif kaynak": how many providers answer for the user and how much
 * of the score they can carry; missing ones link to API Key'lerim.
 */
import { Link } from "react-router";

import type { ProviderKey } from "@/auth/providerKeysApi";
import { apiKeysHref, isActive } from "@/components/providers/providerState";
import { findProviderByName } from "@/lib/providerCatalog";
import { PROVIDER_WEIGHTS } from "@/lib/providerWeights";
import type { ProviderStatusDTO } from "@/types/api";

interface ActiveSourcesSummaryProps {
  providers: readonly ProviderStatusDTO[];
  /** The user's own keys; `null` = use the server configuration. */
  keys: readonly ProviderKey[] | null;
}

export function ActiveSourcesSummary({ providers, keys }: ActiveSourcesSummaryProps) {
  const known = providers
    .map((p) => ({ p, info: findProviderByName(p.name) }))
    .filter((x): x is { p: ProviderStatusDTO; info: NonNullable<typeof x.info> } => !!x.info);
  const active = known.filter((x) => isActive(x.p, keys));
  const missing = known.filter((x) => !isActive(x.p, keys));
  const weight = active.reduce((sum, x) => sum + PROVIDER_WEIGHTS[x.info.id], 0);

  return (
    <div className="flex h-full flex-col justify-center gap-3">
      <p data-testid="active-count" className="text-3xl font-bold text-slate-50">
        {active.length}
        <span className="text-base font-medium text-slate-400"> / {known.length} aktif kaynak</span>
      </p>
      <div
        className="h-1.5 overflow-hidden rounded-full bg-white/10"
        role="img"
        aria-label={`Aktif katsayı: 100 üzerinden ${weight}`}
      >
        <div className="h-full rounded-full bg-[linear-gradient(90deg,#818cf8,#22d3ee)]" style={{ width: `${weight}%` }} />
      </div>
      <p className="text-sm text-slate-400">
        Aktif kaynakların genel skorun en fazla{" "}
        <b data-testid="active-weight" className="text-slate-100">{weight}/100</b> puanını taşıyabilir.
        {missing.length > 0 ? " Eksik key'leri ekleyerek kapsamını artır." : " Bütün kaynaklar aktif."}
      </p>
      {missing.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {missing.map(({ info }) => (
            <Link
              key={info.id}
              to={apiKeysHref(info)}
              className="rounded-full border border-slate-400/30 bg-slate-400/[0.08] px-2.5 py-0.5 text-xs font-semibold text-slate-300 transition hover:border-indigo-400/50 hover:text-white"
            >
              <span lang="en">{info.name}</span> +{PROVIDER_WEIGHTS[info.id]}
            </Link>
          ))}
        </div>
      ) : null}
    </div>
  );
}
