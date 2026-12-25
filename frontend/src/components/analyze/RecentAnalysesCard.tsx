/**
 * "Son analizlerim": this tab's recent analyses (see lib/recentAnalyses).
 * A click analyses the IOC again with the cache on — usually instant.
 */
import { Panel } from "@/components/analyze/Panel";
import type { RecentAnalysis } from "@/lib/recentAnalyses";
import { riskTone } from "@/lib/riskTone";
import type { RiskTone } from "@/lib/riskTone";
import { IOC_KIND_LABEL } from "@/lib/iocKind";
import type { IocKind } from "@/lib/iocKind";

interface RecentAnalysesCardProps {
  items: readonly RecentAnalysis[];
  onOpen: (ioc: string) => void;
  onClear: () => void;
  /** Analysis is not allowed right now (provider-key gate). */
  disabled: boolean;
  /** Epoch ms used for the relative times (injectable for tests). */
  now?: number;
}

const SHORT_LEVEL: Readonly<Record<string, string>> = {
  CRITICAL: "Kritik",
  HIGH: "Yüksek",
  MEDIUM: "Orta",
  LOW: "Düşük",
};

const PILL: Readonly<Record<RiskTone, string>> = {
  red: "border-red-400/35 bg-red-400/[0.14] text-red-300",
  orange: "border-orange-400/35 bg-orange-400/[0.14] text-orange-300",
  yellow: "border-yellow-400/30 bg-yellow-400/[0.12] text-yellow-300",
  green: "border-green-400/30 bg-green-400/[0.12] text-green-300",
  indigo: "border-indigo-400/30 bg-indigo-400/[0.12] text-indigo-200",
};

function ago(at: number, now: number): string {
  const minutes = Math.max(0, Math.floor((now - at) / 60_000));
  if (minutes < 1) return "az önce";
  if (minutes < 60) return `${minutes} dk önce`;
  return `${Math.floor(minutes / 60)} sa önce`;
}

function typeLabel(iocType: string): string {
  return IOC_KIND_LABEL[iocType as IocKind] ?? iocType;
}

export function RecentAnalysesCard({ items, onOpen, onClear, disabled, now = Date.now() }: RecentAnalysesCardProps) {
  return (
    <Panel title="Son analizlerim" icon="report" note="yalnızca bu sekmede · tarayıcıda">
      {items.length === 0 ? (
        <p className="text-sm text-slate-400">
          Henüz analiz yok. Yaptığın analizler burada listelenir; yalnızca bu sekmede tutulur ve
          çıkış yapınca silinir.
        </p>
      ) : (
        <>
          <ul className="-mx-1 space-y-0.5">
            {items.map((item) => (
              <li key={item.ioc}>
                <button
                  type="button"
                  disabled={disabled}
                  aria-label={`Yeniden analiz et: ${item.ioc}`}
                  onClick={() => onOpen(item.ioc)}
                  className="flex w-full min-w-0 items-center gap-2.5 rounded-lg px-2 py-2 text-left transition hover:bg-[linear-gradient(90deg,rgb(99_102_241/0.16),transparent)] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <span className="min-w-0 flex-1 truncate font-mono text-[13px] text-slate-100" title={item.ioc}>
                    {item.ioc}
                  </span>
                  <span className="hidden w-14 shrink-0 text-[11px] text-slate-400 sm:block">
                    {typeLabel(item.iocType)}
                  </span>
                  <span
                    className={`shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${PILL[riskTone(item.level)]}`}
                  >
                    {SHORT_LEVEL[item.level] ?? item.level}
                  </span>
                  <span className="hidden w-16 shrink-0 text-right text-[11.5px] text-slate-500 sm:block">
                    {ago(item.at, now)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <div className="mt-2 flex items-center justify-between gap-2 px-1 text-[11.5px] text-slate-500">
            <span>Tıkla → cache'ten yeniden açılır</span>
            <button type="button" onClick={onClear} className="font-medium text-indigo-300 hover:underline">
              Temizle
            </button>
          </div>
        </>
      )}
    </Panel>
  );
}
