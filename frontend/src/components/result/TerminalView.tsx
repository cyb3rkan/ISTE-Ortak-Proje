/**
 * Terminal view (design G, analysts only): one compact monospace line per
 * provider — name, status and a few scalar fields of its summary.
 */
import type { ProviderResultDTO } from "@/types/api";

const STATUS_CLASS: Record<string, string> = {
  success: "text-green-300",
  not_found: "text-slate-400",
  error: "text-red-300",
  timeout: "text-yellow-200",
  rate_limited: "text-yellow-200",
};

function summarize(summary: Record<string, unknown> | null | undefined): string {
  if (!summary || typeof summary !== "object") return "";
  return Object.entries(summary)
    .filter(([, value]) => ["string", "number", "boolean"].includes(typeof value))
    .slice(0, 4)
    .map(([key, value]) => `${key}=${String(value)}`)
    .join("  ");
}

export function TerminalView({ providers }: { providers: ProviderResultDTO[] }) {
  return (
    <section
      className="glass overflow-x-auto p-4 font-mono text-xs"
      aria-label="Terminal görünümü"
      data-testid="terminal-view"
      lang="en"
    >
      <p className="mb-2 font-sans text-[11px] font-semibold uppercase tracking-wider text-slate-400" lang="tr">
        Terminal görünümü
      </p>
      {providers.length === 0 ? <p className="text-slate-400">no provider results</p> : null}
      {providers.map((provider, index) => (
        <div key={`${provider.name}-${index}`}>
          {index > 0 ? <div className="divider-fade opacity-50" aria-hidden="true" /> : null}
          <div className="grid grid-cols-[minmax(7rem,auto)_7rem_1fr] gap-3 py-1.5">
            <span className="text-slate-200">{provider.name.toLowerCase()}</span>
            <span className={STATUS_CLASS[provider.status] ?? "text-slate-300"}>{provider.status}</span>
            <span className="break-all text-slate-400">{provider.error ? provider.error : summarize(provider.data_summary)}</span>
          </div>
        </div>
      ))}
    </section>
  );
}
