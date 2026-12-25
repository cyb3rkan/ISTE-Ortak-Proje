import { useId } from "react";
import type { ReactNode } from "react";

import { Icon } from "@/components/common/Icon";
import type { IconName } from "@/components/common/Icon";

interface PanelProps {
  title: string;
  icon: IconName;
  /** Small note on the right of the title. */
  note?: ReactNode;
  children: ReactNode;
}

/** Glass card of the analysis page's empty state; a labelled region. */
export function Panel({ title, icon, note, children }: PanelProps) {
  const titleId = useId();
  return (
    <section aria-labelledby={titleId} className="glass flex min-w-0 flex-col">
      <header className="flex items-center gap-2 px-4 py-3">
        <span className="grid h-7 w-7 shrink-0 place-items-center rounded-lg bg-indigo-500/15 text-indigo-200">
          <Icon name={icon} className="h-4 w-4" />
        </span>
        <h2 id={titleId} className="text-sm font-semibold text-slate-100">
          {title}
        </h2>
        {note ? <span className="ml-auto text-right text-[11.5px] text-slate-500">{note}</span> : null}
      </header>
      <div className="divider-fade" aria-hidden="true" />
      <div className="flex-1 p-4">{children}</div>
    </section>
  );
}
