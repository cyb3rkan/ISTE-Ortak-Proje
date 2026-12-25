/**
 * SOC tools under the analyst report: ready-to-adapt hunting queries for the
 * IOC and a STIX 2.1 download. Everything is generated in the browser.
 */
import { useId, useRef, useState } from "react";
import type { KeyboardEvent } from "react";

import { CopyButton } from "@/components/common/CopyButton";
import { downloadTextFile, safeFilename } from "@/lib/download";
import { HUNT_LANGUAGES, huntQueries } from "@/lib/huntQueries";
import type { HuntLanguage } from "@/lib/huntQueries";
import { toStixBundle } from "@/lib/stix";
import type { EnrichmentDTO } from "@/types/api";

export function AnalystTools({ result }: { result: EnrichmentDTO }) {
  const titleId = useId();
  const panelId = useId();
  const [lang, setLang] = useState<HuntLanguage>("splunk");
  const tabs = useRef<Array<HTMLButtonElement | null>>([]);
  const queries = huntQueries(result.ioc, result.ioc_type);
  const query = queries[lang];

  function onTabKey(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
    event.preventDefault();
    const next = (index + (event.key === "ArrowRight" ? 1 : -1) + HUNT_LANGUAGES.length) % HUNT_LANGUAGES.length;
    setLang(HUNT_LANGUAGES[next].id);
    tabs.current[next]?.focus();
  }

  function downloadStix() {
    downloadTextFile(
      safeFilename(`stix-${result.ioc}`, "json"),
      JSON.stringify(toStixBundle([result]), null, 2),
      "application/json",
    );
  }

  return (
    <section aria-labelledby={titleId} className="glass">
      <header className="flex flex-wrap items-center gap-2 px-4 py-3">
        <h2 id={titleId} className="text-sm font-semibold text-slate-100">Tehdit avı ve paylaşım</h2>
        <button
          type="button"
          onClick={downloadStix}
          className="ml-auto rounded-lg border border-indigo-400/40 bg-indigo-500/[0.12] px-3 py-1.5 text-xs font-semibold text-indigo-100 transition hover:brightness-125"
        >
          STIX 2.1 indir
        </button>
      </header>
      <div className="divider-fade" aria-hidden="true" />
      <div className="p-4">
        <div role="tablist" aria-label="Sorgu dili" className="flex flex-wrap gap-1.5">
          {HUNT_LANGUAGES.map((l, i) => (
            <button
              key={l.id}
              ref={(el) => {
                tabs.current[i] = el;
              }}
              type="button"
              role="tab"
              aria-selected={lang === l.id}
              aria-controls={panelId}
              tabIndex={lang === l.id ? 0 : -1}
              onClick={() => setLang(l.id)}
              onKeyDown={(e) => onTabKey(e, i)}
              className={`rounded-lg border px-2.5 py-1 text-xs transition ${
                lang === l.id ? "border-indigo-400/45 bg-indigo-500/15 text-indigo-100" : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
            >
              {l.label}
            </button>
          ))}
        </div>
        <div id={panelId} role="tabpanel" className="mt-3">
          <pre
            data-testid="hunt-query"
            className="overflow-x-auto whitespace-pre-wrap break-all rounded-xl border border-surface-border bg-black/30 p-3 font-mono text-xs leading-relaxed text-slate-200"
          >
            {query}
          </pre>
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
            <p className="text-[11.5px] text-slate-400">
              Şablon: tablo ve alan adlarını kendi ortamına göre uyarla. IOC değeri sorgu diline göre kaçışlandı.
            </p>
            <CopyButton value={query} label="Sorguyu kopyala" />
          </div>
        </div>
      </div>
    </section>
  );
}
