import { useId } from "react";
import { Link } from "react-router";

import type { ProviderKey } from "@/auth/providerKeysApi";
import { StatusBadge } from "@/components/layout/StatusBadge";
import { ProviderLogo } from "@/components/providers/ProviderLogo";
import { CHIP_CLASS, apiKeysHref, keyChip } from "@/components/providers/providerState";
import { IOC_GROUPS } from "@/lib/iocKind";
import { findProviderByName } from "@/lib/providerCatalog";
import { PROVIDER_WEIGHTS, weightColor } from "@/lib/providerWeights";
import type { ProviderStatusDTO } from "@/types/api";

function ago(iso: string | null): string | null {
  if (!iso) return null;
  const ms = Date.now() - Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  const minutes = Math.max(0, Math.floor(ms / 60_000));
  if (minutes < 1) return "az önce";
  if (minutes < 60) return `${minutes} dk önce`;
  if (minutes < 60 * 24) return `${Math.floor(minutes / 60)} sa önce`;
  return `${Math.floor(minutes / (60 * 24))} gün önce`;
}

const chipBase =
  "inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11.5px] font-semibold transition hover:brightness-125 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-300";

function ProviderCard({ provider, keys }: { provider: ProviderStatusDTO; keys: readonly ProviderKey[] | null }) {
  const titleId = useId();
  const info = findProviderByName(provider.name);
  const href = apiKeysHref(info);
  const key = info && keys ? keys.find((k) => k.provider === info.id) : undefined;
  const chip = key ? keyChip(key) : null;
  const checked = ago(key?.checked_at ?? null);

  return (
    <section aria-labelledby={titleId} className="glass flex flex-col p-4">
      <div className="flex items-center gap-3">
        <ProviderLogo id={info?.id ?? null} name={provider.name} />
        <div className="min-w-0 flex-1">
          <h2 id={titleId} lang="en" className="truncate text-[15px] font-semibold text-slate-100">
            {provider.name}
          </h2>
          {info ? (
            <div className="mt-1 flex flex-wrap gap-1">
              {IOC_GROUPS.filter((g) => info.supports.includes(g.group)).map((g) => (
                <span key={g.group} className="rounded-md bg-indigo-500/[0.12] px-1.5 py-0.5 text-[10.5px] text-indigo-200">
                  {g.label}
                </span>
              ))}
            </div>
          ) : null}
        </div>
        {info ? (
          <div className="text-right">
            <span className="inline-flex items-center gap-1.5">
              <span aria-hidden="true" className="h-2.5 w-2.5 rounded-[3px]" style={{ background: weightColor(info.id) }} />
              <b data-testid="provider-weight" className="font-mono text-base text-slate-100">{PROVIDER_WEIGHTS[info.id]}</b>
            </span>
            <p className="text-[10.5px] text-slate-400">katsayı</p>
          </div>
        ) : null}
      </div>

      {info ? (
        <>
          <p className="mb-1 mt-3 text-[10.5px] font-semibold uppercase tracking-wider text-indigo-300">Kontrol eder</p>
          <ul className="list-disc space-y-0.5 pl-4 text-[12.5px] text-slate-300">
            {info.checks.map((check) => (
              <li key={check}>{check}</li>
            ))}
          </ul>
        </>
      ) : null}

      <div className="mt-auto flex flex-wrap items-center gap-x-3 gap-y-2 pt-4">
        {chip ? (
          <Link to={href} data-testid="provider-status-chip" className={`${chipBase} ${CHIP_CLASS[chip.tone]}`}>
            {chip.tone === "ok" ? "●" : chip.tone === "warn" ? "●" : "○"} {chip.label} ›
          </Link>
        ) : (
          // No own-key information (e.g. auth disabled): the server's state, as links.
          <>
            <Link to={href} className="rounded-full focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-300">
              <span data-testid={provider.configured ? "badge-configured" : "badge-no-api-key"}>
                <StatusBadge tone={provider.configured ? "ok" : "neutral"} label={provider.configured ? "Yapılandırıldı" : "API key yok"} />
              </span>
            </Link>
            <Link to={href} className="rounded-full focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-300">
              <span data-testid={provider.enabled ? "badge-enabled" : "badge-disabled"}>
                <StatusBadge tone={provider.enabled ? "ok" : "neutral"} label={provider.enabled ? "Aktif" : "Devre dışı"} />
              </span>
            </Link>
          </>
        )}
        {key?.last4 ? (
          <span className="font-mono text-[11.5px] text-slate-400">
            ••••{key.last4}
            <span className="font-sans">
              {" · "}
              {key.status === "verified" ? (checked ? `doğrulama ${checked}` : "doğrulandı") : "doğrulanmadı"}
            </span>
          </span>
        ) : null}
        {info ? (
          // Same page as on API Key'lerim: a step-by-step guide, or the official docs.
          <Link to={`/settings/api-keys/guides/${info.id}`} className="ml-auto text-xs text-indigo-300 hover:underline">
            Key nasıl alınır? ›
          </Link>
        ) : null}
      </div>

      {provider.last_error ? (
        // Server-side sanitize edilir; React bunu escape eder — asla HTML olarak render edilmez.
        <p className="mt-3 text-xs text-risk-critical">{provider.last_error}</p>
      ) : null}
    </section>
  );
}

export function ProviderStatusGrid({
  providers,
  keys = null,
}: {
  providers: readonly ProviderStatusDTO[];
  /** The signed-in user's own keys; `null` shows the server configuration. */
  keys?: readonly ProviderKey[] | null;
}) {
  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
      {providers.map((p) => (
        <ProviderCard key={p.name} provider={p} keys={keys} />
      ))}
    </div>
  );
}
