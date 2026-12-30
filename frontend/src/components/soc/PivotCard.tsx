/**
 * SOC report G — pivots: analyse a related indicator here, open the IOC on a
 * provider's own page (new tab, no referrer), copy a defanged indicator or a
 * ticket-ready triage note. Hunting queries / STIX stay in AnalystTools.
 */
import { useNavigate } from "react-router";

import { Panel } from "@/components/analyze/Panel";
import { Icon } from "@/components/common/Icon";
import type { AnalyzeIntent } from "@/components/command/CommandPalette";
import { useReportSession } from "@/components/report/useReportAudience";
import { defang, externalLinks, pivotTargets, triageNote } from "@/lib/socPivots";
import type { EnrichmentDTO } from "@/types/api";

import { CopyAction, SubHeading } from "./socUi";

export function PivotCard({ result }: { result: EnrichmentDTO }) {
  const navigate = useNavigate();
  // Administrators read old reports but do not analyse.
  const { isAdmin } = useReportSession();
  const pivots = isAdmin ? [] : pivotTargets(result);
  const links = externalLinks(result.ioc, result.ioc_type);
  const defanged = defang(result.ioc, result.ioc_type);

  const open = (ioc: string) => {
    const intent: AnalyzeIntent = { ioc, autorun: true };
    navigate("/analyze", { state: { intent } });
  };

  return (
    <Panel title="Pivot ve araştırma" icon="search" note="bir sonraki adım">
      <div className="space-y-4">
        {pivots.length ? (
          <div>
            <SubHeading>Bu uygulamada analiz et</SubHeading>
            <ul className="flex flex-wrap gap-2">
              {pivots.map((p) => (
                <li key={p.value}>
                  <button
                    type="button"
                    aria-label={`Analiz et: ${p.value}`}
                    title={p.source}
                    onClick={() => open(p.value)}
                    className="inline-flex max-w-full items-center gap-1.5 rounded-lg border border-indigo-400/45 bg-indigo-500/15 px-3 py-1.5 text-[12.5px] text-indigo-50 transition hover:bg-indigo-500/25"
                  >
                    <Icon name="search" className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate font-mono">{p.value}</span>
                    <span className="text-[11px] text-indigo-200/70">{p.source}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {links.length ? (
          <div>
            <SubHeading>Kaynakta aç (yeni sekme)</SubHeading>
            <ul className="flex flex-wrap gap-2">
              {links.map((l) => (
                <li key={l.name}>
                  <a
                    href={l.href}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 rounded-lg border border-indigo-300/20 bg-white/[0.03] px-3 py-1.5 text-[12.5px] text-indigo-100 transition hover:border-indigo-400/50 hover:bg-indigo-500/10"
                  >
                    {l.name} <span aria-hidden="true">↗</span>
                  </a>
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        <div>
          <SubHeading>Kopyala</SubHeading>
          <div className="flex flex-wrap gap-2">
            <CopyAction value={defanged} label="Defang kopyala">
              <span className="font-mono">{defanged}</span>
              <span className="text-[11px] text-slate-400">defang</span>
            </CopyAction>
            <CopyAction value={triageNote(result)} label="Triaj notunu kopyala">
              <Icon name="copy" className="h-3.5 w-3.5" />
              Triaj notu (Markdown)
            </CopyAction>
          </div>
          <p className="mt-2 text-[11.5px] text-slate-500">
            Triaj notu bu raporu ticket'a yapıştırılabilir kısa bir metne çevirir; IOC her yerde defang edilir. Tehdit avı
            sorguları ve STIX aşağıda.
          </p>
        </div>
      </div>
    </Panel>
  );
}
