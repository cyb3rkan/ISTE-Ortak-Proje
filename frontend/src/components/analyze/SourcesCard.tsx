/**
 * "Sorgulanacak kaynaklar": which providers can answer for the chosen IOC
 * group and whether the user's own key for each is verified (strict own-key
 * mode: providers without a verified key are skipped by the server).
 */
import { Link } from "react-router";

import { Panel } from "@/components/analyze/Panel";
import { API_KEYS_NAV_ITEM } from "@/components/layout/navigation";
import type { ProviderKeyGateState } from "@/hooks/useProviderKeyStatus";
import { IOC_GROUPS } from "@/lib/iocKind";
import type { IocGroup } from "@/lib/iocKind";
import { groupCoverage, verifiedProviderIds } from "@/lib/keyCoverage";
import { providersFor } from "@/lib/providerCatalog";

interface SourcesCardProps {
  group: IocGroup;
  onGroupChange: (group: IocGroup) => void;
  keyState: ProviderKeyGateState;
}

function stateNote(kind: ProviderKeyGateState["kind"]): string | null {
  switch (kind) {
    case "ready":
    case "missing":
      return null;
    case "checking":
      return "Key durumu denetleniyor…";
    case "not-applicable":
      return "Bu kurulumda sunucunun yapılandırılmış key'leri kullanılır.";
    default:
      return "Key durumu şu an okunamıyor; hangi kaynakların kullanılacağına sunucu karar verir.";
  }
}

export function SourcesCard({ group, onGroupChange, keyState }: SourcesCardProps) {
  const providers = providersFor(group);
  const ids = verifiedProviderIds(keyState);
  const known = ids !== null;
  const verified = ids ?? new Set<string>();
  const { ready } = groupCoverage(group, verified);
  const groupLabel = IOC_GROUPS.find((g) => g.group === group)?.label ?? group;
  const note = stateNote(keyState.kind);

  return (
    <Panel title="Sorgulanacak kaynaklar" icon="providers" note={`${groupLabel} için`}>
      <div role="group" aria-label="IOC türü" className="mb-3 flex flex-wrap gap-1.5">
        {IOC_GROUPS.map((g) => (
          <button
            key={g.group}
            type="button"
            aria-pressed={g.group === group}
            onClick={() => onGroupChange(g.group)}
            className={`rounded-lg border px-2.5 py-1 text-xs transition ${
              g.group === group
                ? "border-indigo-400/45 bg-indigo-500/15 text-indigo-100"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            {g.label}
          </button>
        ))}
      </div>

      <ul className="space-y-0.5">
        {providers.map((p) => {
          const ok = verified.has(p.id);
          return (
            <li key={p.id} data-testid={`source-${p.id}`} className="flex items-center gap-2.5 py-1.5 text-sm text-slate-200">
              <span
                aria-hidden="true"
                className={`h-2 w-2 shrink-0 rounded-full ${
                  known && ok ? "bg-risk-low shadow-[0_0_8px_rgb(74_222_128/0.7)]" : "bg-slate-600"
                }`}
              />
              <span lang="en">{p.name}</span>
              {known ? (
                <span className={`ml-auto text-right text-xs ${ok ? "text-green-300" : "text-slate-500"}`}>
                  {ok ? "key doğrulandı" : "key yok → atlanacak"}
                </span>
              ) : null}
            </li>
          );
        })}
      </ul>

      {known ? (
        <div className="mt-3">
          <div className="mb-1.5 flex justify-between text-xs text-slate-400">
            <span>Beklenen kapsam</span>
            <b data-testid="expected-coverage" className="font-semibold text-indigo-200">
              {ready} / {providers.length} kaynak
            </b>
          </div>
          <div
            className="h-1.5 overflow-hidden rounded-full bg-white/10"
            role="img"
            aria-label={`Beklenen kapsam: ${providers.length} kaynaktan ${ready}`}
          >
            <div
              className="h-full rounded-full bg-[linear-gradient(90deg,#818cf8,#22d3ee)]"
              style={{ width: `${providers.length ? (ready / providers.length) * 100 : 0}%` }}
            />
          </div>
          {/* With no verified key at all the key gate above already links there. */}
          {keyState.kind === "ready" && ready < providers.length ? (
            <p className="mt-3 rounded-lg border border-yellow-400/25 bg-yellow-400/[0.07] px-2.5 py-2 text-xs text-yellow-200">
              Eksik key'leri eklersen {groupLabel} analizleri daha güvenilir olur.{" "}
              <Link to={API_KEYS_NAV_ITEM.to} className="font-medium text-indigo-300 hover:underline">
                API Key'lerim →
              </Link>
            </p>
          ) : null}
        </div>
      ) : note ? (
        <p className="mt-3 text-xs text-slate-400">{note}</p>
      ) : null}
    </Panel>
  );
}
