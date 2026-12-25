import { Card } from "@/components/common/Card";
import { EmptyState } from "@/components/common/EmptyState";
import { toDisplayString } from "@/lib/safeRender";
import type { MitreTechniqueDTO } from "@/types/api";

/** Güvenli bir ATT&CK technique URL'i oluşturur, ID geçersizse null döner. */
function techniqueUrl(
  techniqueId: string | null | undefined,
): string | null {
  if (!techniqueId) return null;

  // ATT&CK technique ID formatı: T#### veya opsiyonel .### sub-technique.
  if (!/^T\d{4}(\.\d{3})?$/.test(techniqueId)) return null;

  // Sub-technique path formatı: T1059.001 -> T1059/001
  const [base, sub] = techniqueId.split(".");

  const path = sub ? `${base}/${sub}` : base;

  return `https://attack.mitre.org/techniques/${path}/`;
}

// Backend `basis` değerleri: kanıtın tekniği ne kadar doğrudan desteklediği.
const BASIS_LABEL: Record<string, { label: string; title: string; className: string }> = {
  observed: {
    label: "Observed",
    title: "Provider bu davranışı doğrudan gözlemledi.",
    className: "border-risk-high/40 bg-risk-high/10 text-risk-high",
  },
  reported: {
    label: "Reported",
    title: "Threat intelligence kaynakları bu technique'i ilişkilendiriyor; doğrudan gözlem değil.",
    className: "border-risk-medium/40 bg-risk-medium/10 text-risk-medium",
  },
  contextual: {
    label: "Contextual",
    title: "Altyapı/maruziyet bilgisi; technique'in kullanılabileceğini gösterir, kullanıldığını kanıtlamaz.",
    className: "border-slate-600/50 bg-slate-700/30 text-slate-300",
  },
};

function TechniqueCard({ technique }: { technique: MitreTechniqueDTO }) {
  const url = techniqueUrl(technique.technique_id);
  const basis = technique.basis ? BASIS_LABEL[technique.basis] : undefined;

  return (
    <div className="rounded-md border border-surface-border bg-surface p-3">
      <div className="flex flex-wrap items-center gap-2">
        {technique.technique_id ? (
          url ? (
            <a
              href={url}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-sm bg-accent/10 px-2 py-0.5 font-mono text-xs text-accent hover:underline"
            >
              {technique.technique_id}
            </a>
          ) : (
            <span className="rounded-sm bg-slate-700/40 px-2 py-0.5 font-mono text-xs text-slate-300">
              {technique.technique_id}
            </span>
          )
        ) : null}

        <span className="text-sm font-medium text-slate-200">
          {technique.technique_name ?? "Unknown technique"}
        </span>

        {basis ? (
          <span
            data-testid="mitre-basis-badge"
            data-basis={technique.basis ?? undefined}
            title={basis.title}
            className={`rounded-sm border px-1.5 py-0.5 text-[11px] font-medium ${basis.className}`}
          >
            {basis.label}
          </span>
        ) : (
          // `basis` gelmedi: eşleşme asla gözlem gibi sunulmaz.
          <span
            data-testid="mitre-basis-badge"
            data-basis="unknown"
            title="API bu eşleşmenin observed, reported veya contextual olduğunu bildirmedi."
            className="rounded-sm border border-slate-600/50 bg-slate-700/20 px-1.5 py-0.5 text-[11px] font-medium text-slate-400"
          >
            Basis bildirilmedi
          </span>
        )}
      </div>

      {technique.description ? (
        // Düz metin — React escape eder, asla HTML olarak render edilmez.
        <p className="mt-1 wrap-break-word text-sm text-slate-400">
          {technique.description}
        </p>
      ) : null}

      {technique.evidence ? (
        <p className="mt-1 wrap-break-word text-xs text-slate-500">
          {/* Provider sinyalinden türetilir: görünmez karakterler işaretlenir. */}
          Evidence: {toDisplayString(technique.evidence)}
        </p>
      ) : null}
    </div>
  );
}

/** Teknikleri tactic bazında gruplar ve kolon benzeri bir yapı ile gösterir. */
export function MitreMatrix({
  techniques,
}: {
  techniques: MitreTechniqueDTO[];
}) {
  if (techniques.length === 0) {
    return (
      <Card title="MITRE ATT&CK">
        <div data-testid="mitre-empty">
          <EmptyState
            title="Eşleşen MITRE ATT&CK technique bulunamadı"
            description="Provider sinyalleri belirli bir ATT&CK technique'ini destekleyecek kanıt içermiyor."
          />
        </div>
      </Card>
    );
  }

  // İlk görülme sırasını koruyarak stable tactic gruplaması yap.
  const groups = new Map<string, MitreTechniqueDTO[]>();

  for (const technique of techniques) {
    const tactic = technique.tactic?.trim() || "Uncategorized";

    const list = groups.get(tactic) ?? [];

    list.push(technique);

    groups.set(tactic, list);
  }

  return (
    <Card title={`MITRE ATT&CK (${techniques.length})`}>
      <p
        data-testid="mitre-basis-note"
        className="mb-3 text-xs text-slate-500"
      >
        Technique'ler provider sinyallerinden türetilen olası eşleşmelerdir.
        Yalnızca “Observed” etiketli olanlar doğrudan gözlenmiş davranışa
        dayanır; diğerleri threat intelligence raporu (Reported) veya bağlamsal
        (Contextual) bilgidir.
      </p>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {[...groups.entries()].map(([tactic, list]) => (
          <div key={tactic}>
            <h3 lang="en" className="mb-2 text-xs font-semibold uppercase tracking-wide text-accent">
              {tactic}
            </h3>

            <div className="space-y-2">
              {list.map((technique, i) => (
                <TechniqueCard key={i} technique={technique} />
              ))}
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}