/**
 * Table of contents of a saved report (design H). Plain in-page anchors to
 * the section ids AnalystReport / EverydayReport render.
 */
export interface TocSection {
  id: string;
  label: string;
}

export function ReportToc({ sections }: { sections: readonly TocSection[] }) {
  return (
    <nav aria-label="Rapor içindekiler" className="report-toc lg:sticky lg:top-0">
      <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Rapor</p>
      <ul className="space-y-1 text-sm">
        {sections.map((section) => (
          <li key={section.id}>
            <a
              href={`#${section.id}`}
              className="block rounded-lg px-2.5 py-1.5 text-slate-300 transition hover:bg-[linear-gradient(90deg,rgb(99_102_241/0.22),rgb(99_102_241/0.04))] hover:text-white"
            >
              {section.label}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}
