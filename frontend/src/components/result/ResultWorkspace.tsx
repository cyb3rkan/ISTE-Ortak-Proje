/**
 * Analysis result workspace (designs A + D + E + G, revised 2026-12-25).
 *
 * The verdict hero comes first and is the only place that shows and copies
 * the indicator; its toolbar holds the page's actions. Then the role-based
 * report (ReportView — still the only place that decides what each audience
 * sees), the AI side panel on wide screens and, for analysts, an optional
 * terminal view. Without an AI narrative the side panel starts as a one-line
 * notice: the rule-based summary would only repeat the report. Accounts that can
 * ask for an AI comment get that control in its place.
 *
 * Shortcuts: C copies the indicator, I toggles the AI panel, T toggles the
 * terminal view (analysts). They never fire while typing in a field.
 */
import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

import { AiCommentCard } from "@/components/ai/AiCommentCard";
import { Icon } from "@/components/common/Icon";
import type { IconName } from "@/components/common/Icon";
import { effectiveAudience } from "@/components/report/reportAudience";
import type { ReportAudience } from "@/components/report/reportAudience";
import { ReportView } from "@/components/report/ReportView";
import type { AiComments } from "@/hooks/useAiComments";
import { useHotkeys } from "@/hooks/useHotkeys";
import { defang, triageNote } from "@/lib/socPivots";
import type { EnrichmentDTO } from "@/types/api";
import { AiSidePanel } from "./AiSidePanel";
import { CompletionNotice } from "./CompletionNotice";
import { TerminalView } from "./TerminalView";
import { VerdictHero } from "./VerdictHero";

interface ResultWorkspaceProps {
  result: EnrichmentDTO;
  audience: ReportAudience;
  /** Kept for callers; the role is shown in the top bar, not repeated here. */
  accountRoleLabel?: string | null;
  isAdmin?: boolean;
  /** Single analysis: complete the missing provider answers ("Eksikleri tamamla"). */
  onCompleteMissing?: () => void;
  completing?: boolean;
  completeError?: string | null;
  /** The page's AI comments; `result` already carries its own. */
  comments?: AiComments;
}

const TOOL =
  "inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-1.5 text-[12.5px] text-slate-200 transition hover:border-indigo-400/45 hover:bg-indigo-500/10 aria-pressed:border-indigo-400/50 aria-pressed:bg-indigo-500/15 aria-pressed:text-indigo-100";

interface ToolButtonProps {
  label: string;
  icon?: IconName;
  hotkey?: string;
  pressed?: boolean;
  onClick: () => void;
  children: ReactNode;
}

/** Toolbar button; its accessible name stays constant while the text gives feedback. */
function ToolButton({ label, icon, hotkey, pressed, onClick, children }: ToolButtonProps) {
  return (
    <button type="button" aria-label={label} aria-pressed={pressed} onClick={onClick} className={TOOL}>
      {icon ? <Icon name={icon} className="h-3.5 w-3.5 text-indigo-300" /> : null}
      {children}
      {hotkey ? <span className="kbd ml-0.5 hidden sm:inline-flex">{hotkey}</span> : null}
    </button>
  );
}

function useCopy(): [string | null, (key: string, value: string) => void] {
  const [copied, setCopied] = useState<string | null>(null);
  const copy = (key: string, value: string) => {
    navigator.clipboard
      ?.writeText(value)
      .then(() => {
        setCopied(key);
        window.setTimeout(() => setCopied((current) => (current === key ? null : current)), 1500);
      })
      .catch(() => {
        /* clipboard unavailable — nothing to do */
      });
  };
  return [copied, copy];
}

export function ResultWorkspace({
  result,
  audience,
  isAdmin,
  onCompleteMissing,
  completing,
  completeError,
  comments,
}: ResultWorkspaceProps) {
  const analyst = effectiveAudience(audience, result.meta) === "analyst";
  const fromAi = result.ai_analysis?.source === "ai";
  const [aiOpen, setAiOpen] = useState(fromAi);
  // A comment that arrives opens the panel it is shown in.
  useEffect(() => {
    if (fromAi) setAiOpen(true);
  }, [fromAi]);
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [copied, copy] = useCopy();
  const note = useMemo(() => (analyst ? triageNote(result) : ""), [analyst, result]);

  const copyIoc = () => copy("ioc", result.ioc);

  useHotkeys({
    c: copyIoc,
    i: () => setAiOpen((open) => !open),
    ...(analyst ? { t: () => setTerminalOpen((open) => !open) } : {}),
  });

  const toolbar = (
    <div className="flex flex-wrap items-center gap-2" data-testid="shortcut-bar">
      <ToolButton label="IOC kopyala (C)" icon="copy" hotkey="C" onClick={copyIoc}>
        {copied === "ioc" ? "Kopyalandı" : "IOC kopyala"}
      </ToolButton>
      {analyst ? (
        <>
          <ToolButton label="Defang kopyala" onClick={() => copy("defang", defang(result.ioc, result.ioc_type))}>
            {copied === "defang" ? "Kopyalandı" : "Defang"}
          </ToolButton>
          <ToolButton label="Triaj notunu kopyala" icon="report" onClick={() => copy("note", note)}>
            {copied === "note" ? "Kopyalandı" : "Triaj notu"}
          </ToolButton>
        </>
      ) : null}
      <span className="flex-1" aria-hidden="true" />
      <ToolButton label="Özet paneli (I)" icon="sparkles" hotkey="I" pressed={aiOpen} onClick={() => setAiOpen((open) => !open)}>
        {fromAi ? "Yapay zekâ yorumu" : "Özet paneli"}
      </ToolButton>
      {analyst ? (
        <ToolButton label="Terminal görünümü (T)" icon="terminal" hotkey="T" pressed={terminalOpen} onClick={() => setTerminalOpen((open) => !open)}>
          Terminal
        </ToolButton>
      ) : null}
    </div>
  );

  return (
    <div className="space-y-4">
      <VerdictHero result={result} analyst={analyst} toolbar={toolbar} />

      <CompletionNotice
        completion={result.completion}
        onComplete={onCompleteMissing}
        completing={completing}
        error={completeError}
      />

      {comments?.enabled ? <AiCommentCard comments={comments} reportId={result.report_id} result={result} /> : null}

      {!comments?.enabled && !aiOpen && !fromAi ? (
        <p
          data-testid="ai-slim-notice"
          className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl border border-white/[0.07] bg-white/[0.02] px-4 py-2.5 text-[13px] text-slate-400"
        >
          <Icon name="sparkles" className="h-4 w-4 shrink-0 text-indigo-300/70" />
          <span className="min-w-0 flex-1">
            <b className="font-medium text-slate-200">Yapay zekâ yorumu yok</b> — sonuç kural tabanlı (deterministic) skora dayanıyor.
            {analyst ? " Önerilen adımlar kural tabanlı özette." : null}
          </span>
          <button
            type="button"
            onClick={() => setAiOpen(true)}
            className="font-medium text-indigo-300 hover:text-indigo-200 hover:underline"
          >
            Özet panelini aç
          </button>
        </p>
      ) : null}

      <div className={`grid gap-4 ${aiOpen ? "xl:grid-cols-[minmax(0,1fr)_320px]" : ""}`}>
        <div className="min-w-0 space-y-4">
          {analyst && terminalOpen ? <TerminalView providers={result.providers} /> : null}
          <ReportView result={result} audience={audience} isAdmin={isAdmin} embedded />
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
    </div>
  );
}
