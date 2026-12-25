/**
 * Analysis result workspace (designs A + D + E + G).
 *
 * Verdict hero first; then the role-based report (ReportView, unchanged —
 * still the only place that decides what each audience sees), the AI side
 * panel on the right on wide screens, and for analysts an optional terminal
 * view. Shortcuts: C copies the indicator, I toggles the AI panel, T toggles
 * the terminal view (analysts). They never fire while typing in a field.
 */
import { useState } from "react";

import { Icon } from "@/components/common/Icon";
import { effectiveAudience } from "@/components/report/reportAudience";
import type { ReportAudience } from "@/components/report/reportAudience";
import { ReportView } from "@/components/report/ReportView";
import { useHotkeys } from "@/hooks/useHotkeys";
import type { EnrichmentDTO } from "@/types/api";
import { AiSidePanel } from "./AiSidePanel";
import { TerminalView } from "./TerminalView";
import { VerdictHero } from "./VerdictHero";

interface ResultWorkspaceProps {
  result: EnrichmentDTO;
  audience: ReportAudience;
  accountRoleLabel?: string | null;
  isAdmin?: boolean;
}

export function ResultWorkspace({ result, audience, accountRoleLabel, isAdmin }: ResultWorkspaceProps) {
  const analyst = effectiveAudience(audience, result.meta) === "analyst";
  const [aiOpen, setAiOpen] = useState(true);
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  async function copyIoc() {
    try {
      await navigator.clipboard?.writeText(result.ioc);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable — nothing to do */
    }
  }

  useHotkeys({
    c: () => void copyIoc(),
    i: () => setAiOpen((open) => !open),
    ...(analyst ? { t: () => setTerminalOpen((open) => !open) } : {}),
  });

  return (
    <div className="space-y-4">
      <VerdictHero result={result} />

      <p className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-400" data-testid="shortcut-bar">
        <button type="button" onClick={() => void copyIoc()} className="inline-flex items-center gap-1.5 hover:text-slate-200">
          <span className="kbd">C</span> {copied ? "Kopyalandı" : "IOC kopyala"}
        </button>
        <button type="button" onClick={() => setAiOpen((open) => !open)} className="inline-flex items-center gap-1.5 hover:text-slate-200" aria-pressed={aiOpen}>
          <span className="kbd">I</span> AI paneli
        </button>
        {analyst ? (
          <button type="button" onClick={() => setTerminalOpen((open) => !open)} className="inline-flex items-center gap-1.5 hover:text-slate-200" aria-pressed={terminalOpen}>
            <span className="kbd">T</span> Terminal görünümü
          </button>
        ) : null}
        <span className="inline-flex items-center gap-1.5">
          <span className="kbd">Ctrl K</span> Yeni arama
        </span>
      </p>

      <div className={`grid gap-4 ${aiOpen ? "xl:grid-cols-[minmax(0,1fr)_320px]" : ""}`}>
        <div className="min-w-0 space-y-4">
          {analyst && terminalOpen ? <TerminalView providers={result.providers} /> : null}
          <ReportView
            result={result}
            audience={audience}
            accountRoleLabel={accountRoleLabel}
            isAdmin={isAdmin}
          />
        </div>
        {aiOpen ? (
          <div className="xl:sticky xl:top-0 xl:self-start">
            <AiSidePanel
              analysis={result.ai_analysis}
              audience={analyst ? "analyst" : "everyday"}
              onClose={() => setAiOpen(false)}
            />
          </div>
        ) : null}
      </div>
      {!aiOpen ? (
        <button
          type="button"
          onClick={() => setAiOpen(true)}
          className="inline-flex items-center gap-2 rounded-lg bg-white/5 px-3 py-1.5 text-xs text-slate-300 ring-1 ring-white/10 hover:bg-white/10"
        >
          <Icon name="sparkles" className="h-3.5 w-3.5 text-indigo-300" />
          AI panelini aç
        </button>
      ) : null}
    </div>
  );
}
