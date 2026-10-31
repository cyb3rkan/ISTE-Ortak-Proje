/**
 * Normal Kullanıcı / Yönetici raporu için MITRE ATT&CK özeti.
 *
 * Dil kuralı (tüm roller): anlatım Türkçe, teknik terimler İngilizce. Tactic
 * ve technique adları ile technique ID'leri olduğu gibi (İngilizce) gösterilir;
 * her tactic'in ne anlama geldiği ve eşleşmenin `basis`'i Türkçe açıklanır.
 * Backend'in İngilizce `description` metni burada gösterilmez (SOC raporunda
 * vardır); `basis` gelmeyen eşleşme asla "Observed" gibi sunulmaz.
 */

import { Card } from "@/components/common/Card";
import type { MitreTechniqueDTO } from "@/types/api";

// ATT&CK Enterprise tactic'lerinin kısa Türkçe açıklaması (tactic adı İngilizce kalır).
const TACTIC_MEANING: Readonly<Record<string, string>> = {
  reconnaissance: "Hedef hakkında bilgi toplama.",
  "resource development": "Saldırı için altyapı veya kaynak hazırlama.",
  "initial access": "Bir sisteme ilk erişimi elde etme.",
  execution: "Bir sistemde zararlı kod çalıştırma.",
  persistence: "Sistemde kalıcı hale gelme.",
  "privilege escalation": "Daha yüksek yetki elde etme.",
  "defense evasion": "Güvenlik önlemlerinden kaçma.",
  "credential access": "Parola veya kimlik bilgisi (credential) ele geçirme.",
  discovery: "Sistem veya ağ hakkında keşif yapma.",
  "lateral movement": "Ağ içinde başka sistemlere yayılma.",
  collection: "Veri toplama.",
  "command and control": "Ele geçirilmiş sistemlerle uzaktan iletişim kurma (C2).",
  exfiltration: "Veriyi dışarı sızdırma.",
  impact: "Sistemlere veya verilere zarar verme.",
};

const BASIS: Readonly<Record<string, { label: string; note: string }>> = {
  observed: { label: "Observed", note: "Provider'lar bu davranışı doğrudan gözlemlemiş." },
  reported: {
    label: "Reported",
    note: "Threat intelligence kaynakları bu technique'i ilişkilendiriyor; doğrudan gözlem değil.",
  },
  contextual: {
    label: "Contextual",
    note: "Yalnızca bağlamsal bir ipucu; bu davranışın gerçekleştiği kanıtlanmadı.",
  },
};

const BASIS_UNKNOWN = {
  label: "Basis bildirilmedi",
  note: "Bu eşleşmenin dayanağı bildirilmedi; gerçekleştiği kanıtlanmış sayılmamalı.",
};

const UNCATEGORIZED = "Uncategorized";

interface EverydayMitreSummaryProps {
  techniques: MitreTechniqueDTO[];
}

export function EverydayMitreSummary({ techniques }: EverydayMitreSummaryProps) {
  // Tactic bazında, ilk görülme sırasıyla grupla.
  const groups = new Map<string, MitreTechniqueDTO[]>();
  for (const t of techniques) {
    const tactic = t.tactic?.trim() || UNCATEGORIZED;
    groups.set(tactic, [...(groups.get(tactic) ?? []), t]);
  }

  return (
    <Card title="MITRE ATT&CK">
      {groups.size === 0 ? (
        <p className="text-sm text-slate-400" data-testid="everyday-mitre-empty">
          Bulgular herhangi bir MITRE ATT&CK technique'iyle eşleşmedi.
        </p>
      ) : (
        <>
          <p className="mb-3 text-xs text-slate-400">
            Bulgular aşağıdaki MITRE ATT&CK tactic ve technique'leriyle ilişkilendirilebilir. Bunlar
            olası eşleşmelerdir; her maddenin basis'i ne kadar doğrudan olduğunu söyler.
          </p>
          <ul className="space-y-2" data-testid="everyday-mitre-list">
            {[...groups.entries()].map(([tactic, list]) => {
              const meaning = TACTIC_MEANING[tactic.toLowerCase()];
              return (
                <li key={tactic} className="rounded-md border border-surface-border bg-surface p-3">
                  <p className="text-sm font-semibold text-accent">{tactic}</p>
                  {meaning ? <p className="text-xs text-slate-400">{meaning}</p> : null}
                  <ul className="mt-2 space-y-2">
                    {list.map((t, i) => {
                      const basis = (t.basis && BASIS[t.basis]) || BASIS_UNKNOWN;
                      return (
                        <li key={`${t.technique_id ?? "x"}-${i}`}>
                          <div className="flex flex-wrap items-center gap-2">
                            {t.technique_id ? (
                              <span className="rounded-sm bg-accent/10 px-2 py-0.5 font-mono text-xs text-accent">
                                {t.technique_id}
                              </span>
                            ) : null}
                            <span className="text-sm text-slate-200">
                              {t.technique_name ?? "Unknown technique"}
                            </span>
                            <span className="rounded-sm border border-slate-600/50 bg-slate-700/20 px-1.5 py-0.5 text-[11px] text-slate-300">
                              {basis.label}
                            </span>
                          </div>
                          <p className="mt-1 text-xs text-slate-400">{basis.note}</p>
                        </li>
                      );
                    })}
                  </ul>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </Card>
  );
}
