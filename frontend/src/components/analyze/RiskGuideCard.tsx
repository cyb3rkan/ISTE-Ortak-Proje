/**
 * "Sonuç nasıl okunur" (option B): each level with what to do about it;
 * opening a row tells why a result lands there. Wording follows the
 * deterministic rules in ioc_enricher/core/scoring.py; score bands are
 * left out on purpose (the server can be configured with other thresholds).
 */
import { Panel } from "@/components/analyze/Panel";

const LEVELS = [
  {
    name: "Kritik",
    lower: "kritik",
    action: "Engelle",
    dot: "bg-risk-critical shadow-[0_0_8px_rgb(248_113_113/0.7)]",
    pill: "border-red-400/35 bg-red-400/[0.14] text-red-300",
    why: "Birden çok kaynak aynı anda güçlü kötü sinyal veriyor.",
    todo: "Hemen engelle, olay kaydı aç.",
  },
  {
    name: "Yüksek",
    lower: "yüksek",
    action: "İncele",
    dot: "bg-risk-high shadow-[0_0_8px_rgb(251_146_60/0.6)]",
    pill: "border-orange-400/35 bg-orange-400/[0.14] text-orange-300",
    why: "En az bir güvenilir kaynak açıkça kötü diyor.",
    todo: "Engelleme listesine al, loglarda ara.",
  },
  {
    name: "Orta",
    lower: "orta",
    action: "İzle",
    dot: "bg-risk-medium shadow-[0_0_8px_rgb(250_204_21/0.5)]",
    pill: "border-yellow-400/30 bg-yellow-400/[0.12] text-yellow-300",
    why: "Şüpheli ama tek ya da zayıf sinyal var.",
    todo: "İzlemeye al, bağlamla değerlendir.",
  },
  {
    name: "Düşük",
    lower: "düşük",
    action: "İşlem yok",
    dot: "bg-risk-low shadow-[0_0_8px_rgb(74_222_128/0.6)]",
    pill: "border-green-400/30 bg-green-400/[0.12] text-green-300",
    why: "Kaynaklar kötü bir şey bulmadı.",
    todo: "İşlem gerekmez; kapsam düşükse yeniden dene.",
  },
  {
    name: "Bilinmiyor",
    lower: "bilinmiyor",
    action: "Güvenli sayma",
    dot: "bg-slate-400",
    pill: "border-slate-400/30 bg-slate-400/[0.12] text-slate-200",
    why: "Kaynaklar karar verecek kadar bilgi döndürmedi (ör. VirusTotal'da kaydı olmayan bir hash veya URL).",
    todo: "Temiz kabul etme; bir süre sonra yeniden analiz et.",
  },
] as const;

export function RiskGuideCard() {
  return (
    <Panel title="Sonuç nasıl okunur" icon="shield">
      <div className="space-y-0.5">
        {LEVELS.map((level) => (
          <details key={level.name} data-testid="risk-guide-row" className="group rounded-lg">
            <summary className="flex cursor-pointer list-none items-center gap-2.5 rounded-lg px-1 py-1.5 text-[13px] text-slate-100 hover:bg-white/[0.04] [&::-webkit-details-marker]:hidden">
              <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${level.dot}`} />
              <span data-testid="risk-guide-level">{level.name}</span>
              <span
                data-testid="risk-guide-action"
                className={`ml-auto rounded-full border px-2 py-0.5 text-[11px] font-semibold ${level.pill}`}
              >
                {level.action}
              </span>
              <span aria-hidden="true" className="text-slate-500 transition-transform group-open:rotate-90">
                ›
              </span>
            </summary>
            <p className="mb-2 ml-5 mt-0.5 text-xs leading-relaxed text-slate-400">
              <b className="font-semibold text-slate-200">Neden {level.lower}?</b> {level.why}
              <br />
              <b className="font-semibold text-slate-200">Ne yapmalı?</b> {level.todo}
            </p>
          </details>
        ))}
      </div>
      <p className="mt-3 text-xs leading-relaxed text-slate-400">
        <b className="font-semibold text-slate-200">Güven</b>: Kaynakların birbirini ne kadar doğruladığı.
        <br />
        <b className="font-semibold text-slate-200">Kapsam</b>: Sorgulanan kaynaklardan kaçının yanıt verdiği.
      </p>
    </Panel>
  );
}
