/**
 * "Ne yapmalıyım?" — plain, indicator-specific steps for the everyday report.
 *
 * Chooses only from the backend's verdict inputs (verdict, human-review and
 * no-known-threat flags, known-test-file flag); it adds no threshold or score
 * of its own. "No known threat" is said only when the backend says so.
 */
import { useId } from "react";

import { detectIocKind, groupOf } from "@/lib/iocKind";
import type { IocGroup } from "@/lib/iocKind";
import { humanReviewCause, noKnownThreat, verdictLevel, type HumanReviewCause } from "@/lib/verdict";
import type { EnrichmentDTO } from "@/types/api";

type Tone = "danger" | "review" | "care" | "unknown" | "low" | "ok" | "test";

const TONE: Readonly<Record<Tone, { label: string; dot: string; text: string }>> = {
  danger: { label: "Tehlikeli", dot: "bg-risk-critical", text: "text-red-300" },
  care: { label: "Dikkat", dot: "bg-risk-medium", text: "text-yellow-300" },
  review: { label: "İnsan incelemesi gerekli", dot: "bg-risk-high", text: "text-orange-300" },
  unknown: { label: "Bilinmiyor", dot: "bg-slate-400", text: "text-slate-300" },
  low: { label: "Belirgin tehdit yok", dot: "bg-risk-low", text: "text-green-300" },
  ok: { label: "Bilinen bir tehdit yok", dot: "bg-risk-low", text: "text-green-300" },
  test: { label: "Test dosyası", dot: "bg-indigo-300", text: "text-indigo-200" },
};

const REVIEW_FIRST_STEP: Readonly<Record<HumanReviewCause, string>> = {
  conflict: "Kaynaklar birbiriyle çelişiyor; sonucu güvenli kabul etme.",
  scanner: "Bu adres bilinen bir internet tarayıcısına ait; tarama zararsız olabilir ama sonucu güvenli kabul etme.",
  other: "Bu sonucu bir uzmanın gözden geçirmesi gerekiyor; güvenli kabul etme.",
};

const DANGER_STEPS: Readonly<Record<IocGroup, string[]>> = {
  email: [
    "Bu adresten gelen e-postadaki bağlantılara tıklama ve ekleri açma.",
    "E-postayı bilgi güvenliği ekibine “şüpheli e-posta” olarak bildir.",
    "Bu e-postadaki bir bağlantıdan şifre girdiysen şifreni hemen değiştir.",
  ],
  url: [
    "Bu adrese girme ve bağlantıyı başkalarıyla paylaşma.",
    "Girdiysen ve şifre ya da kart bilgisi yazdıysan şifreni hemen değiştir, gerekirse bankanı ara.",
    "Adresi bilgi güvenliği ekibine bildir.",
  ],
  domain: [
    "Bu adrese girme ve bu alan adından gelen bağlantılara tıklama.",
    "Girdiysen ve bilgi yazdıysan şifreni hemen değiştir.",
    "Alan adını bilgi güvenliği ekibine bildir.",
  ],
  ip: [
    "Bu IP adresinden gelen bağlantıları ve e-postaları şüpheli say.",
    "Cihazında bu adresle ilgili bir uyarı gördüysen ekran görüntüsünü al.",
    "Ağ yöneticine veya bilgi güvenliği ekibine bildir.",
  ],
  hash: [
    "Bu dosyayı açma veya çalıştırma.",
    "İndirdiysen sil ve antivirüs taraması başlat.",
    "Dosyanın adını ve nereden geldiğini bilgi güvenliği ekibine bildir.",
  ],
};

/** Group of the analysed indicator (backend type first, the text as a fallback). */
function groupFor(result: EnrichmentDTO): IocGroup {
  const t = result.ioc_type.toLowerCase();
  if (t === "ipv4" || t === "ipv6") return "ip";
  if (t === "md5" || t === "sha1" || t === "sha256") return "hash";
  if (t === "url" || t === "domain" || t === "email") return t;
  const kind = detectIocKind(result.ioc);
  return kind ? groupOf(kind) : "url";
}

export function actionPlan(result: EnrichmentDTO): { tone: Tone; steps: string[] } {
  const risk = result.risk;
  if (risk.is_known_test_file) {
    return {
      tone: "test",
      steps: [
        "Ek bir işlem gerekmez; bu dosya güvenlik ürünlerini denemek için kullanılır.",
        "Dosyayı beklenmedik bir yerde gördüysen bilgi güvenliği ekibine sor.",
      ],
    };
  }
  const level = verdictLevel(risk, result.completion);
  if (level === "UNKNOWN" && risk.evidence_status === "insufficient_data") {
    return {
      tone: "unknown",
      steps: [
        "Sonucu güvenli kabul etme; kaynaklardan yeterli bilgi gelmedi.",
        "Bir süre sonra yeniden analiz et.",
        "Acil bir durumsa bilgi güvenliği ekibine danış.",
      ],
    };
  }
  const danger = DANGER_STEPS[groupFor(result)];
  if (level === "CRITICAL" || level === "HIGH") return { tone: "danger", steps: danger };
  const review = humanReviewCause(result);
  if (review) {
    // A person must look (contradicting sources, a known scanner, or the AI asked):
    // a low score must not read as "nothing to do". The first step names the cause.
    return {
      tone: "review",
      steps: [
        REVIEW_FIRST_STEP[review],
        `Emin olana kadar: ${danger[0].charAt(0).toLocaleLowerCase("tr-TR")}${danger[0].slice(1)}`,
        "Bilgi güvenliği ekibinden bu sonuca bakmasını iste.",
      ],
    };
  }
  if (level === "MEDIUM") {
    return {
      tone: "care",
      steps: [
        `Emin olana kadar: ${danger[0].charAt(0).toLocaleLowerCase("tr-TR")}${danger[0].slice(1)}`,
        "Kaynağı tanımıyorsan güvenli kabul etme.",
        "Şüphen sürüyorsa bilgi güvenliği ekibine danış.",
      ],
    };
  }
  if (level === "LOW" && noKnownThreat(risk)) {
    return {
      tone: "ok",
      steps: [
        "Şu an bilinen bir tehdit görünmüyor; normal şekilde devam edebilirsin.",
        "Beklemediğin bir mesajda karşılaştıysan yine de dikkatli ol.",
        "Şüphen varsa bilgi güvenliği ekibine sor.",
      ],
    };
  }
  if (level === "LOW") {
    return {
      tone: "low",
      steps: [
        "Kaynaklarda belirgin bir tehdit bulunmadı; ama bu, kesin olarak güvenli olduğu anlamına gelmez.",
        "Beklemediğin bir mesajda karşılaştıysan dikkatli ol.",
        "Şüphen varsa bilgi güvenliği ekibine sor.",
      ],
    };
  }
  return {
    tone: "unknown",
    steps: ["Sonucu güvenli kabul etme.", "Gerekirse yeniden analiz et veya bilgi güvenliği ekibine danış."],
  };
}

export function EverydayActions({ result }: { result: EnrichmentDTO }) {
  const titleId = useId();
  const { tone, steps } = actionPlan(result);
  const t = TONE[tone];
  return (
    <section aria-labelledby={titleId} className="glass p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h2 id={titleId} className="text-base font-semibold text-slate-50">Ne yapmalıyım?</h2>
        <span data-testid="action-verdict" className={`ml-auto inline-flex items-center gap-1.5 text-sm font-semibold ${t.text}`}>
          <span aria-hidden="true" className={`h-2.5 w-2.5 rounded-full ${t.dot}`} />
          {t.label}
        </span>
      </div>
      <ol className="mt-3 space-y-2">
        {steps.map((step, i) => (
          <li key={step} className="flex gap-3 text-sm text-slate-200">
            <span aria-hidden="true" className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-indigo-500/20 text-xs font-bold text-indigo-100">
              {i + 1}
            </span>
            <span className="pt-0.5">{step}</span>
          </li>
        ))}
      </ol>
    </section>
  );
}
