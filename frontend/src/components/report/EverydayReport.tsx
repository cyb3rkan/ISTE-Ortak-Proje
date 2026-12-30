/**
 * Normal Kullanıcı / Yönetici raporu.
 *
 * Dil kuralı (tüm roller): anlatım Türkçe, teknik terimler İngilizce
 * (IOC, provider, risk score, detection confidence, MITRE ATT&CK, …).
 *
 * Bu ağaç analist içeriğini HİÇ render etmez (CSS ile gizleme değil): ham
 * sağlayıcı alanları, `reasons` metinleri, uygulanan kural kodları, MITRE
 * ID'leri, `analyst_note` ve AI çağrı metadata'sı burada yoktur.
 *
 * AI analizi (özet, temel bulgular, öncelikli öneriler, gerekçeler) projenin
 * ana çıktısıdır ve her rol için gösterilir — yalnızca `source: "ai"` ise ve
 * açıkça AI etiketiyle.
 * Önemli: bu bir sunum sınırıdır; backend aynı DTO'yu döndürmeye devam eder.
 */

import { Link } from "react-router";
import { EverydayActions } from "@/components/report/EverydayActions";

import { Card } from "@/components/common/Card";
import { AIAnalysisPanel } from "@/components/enrich/AIAnalysisPanel";
import { CopyButton } from "@/components/common/CopyButton";
import { ProviderResults } from "@/components/enrich/ProviderResults";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import { revealInvisible } from "@/lib/safeRender";
import { humanReviewCause, noKnownThreat, verdictLevel, type HumanReviewCause } from "@/lib/verdict";
import type { AIAnalysisDTO, EnrichmentDTO, RiskDTO } from "@/types/api";
import { EverydayMitreSummary } from "./EverydayMitreSummary";
import { CoveragePanel, LEVEL_PLAIN, ScoreConfidencePanel } from "./RiskExplainers";
import { plainIocType, providerStatusInfo } from "./reportLanguage";

const PROVIDER_LABELS: Readonly<Record<string, string>> = {
  virustotal: "VirusTotal",
  abuseipdb: "AbuseIPDB",
  shodan: "Shodan",
  otx: "AlienVault OTX",
  crowdsec: "CrowdSec",
  greynoise: "GreyNoise", // saved reports from before CrowdSec
  zerobounce: "ZeroBounce",
};

interface Verdict {
  headline: string;
  meaning: string;
  advice: string;
}

/** Plain answer when a person must look; the text names the real cause. */
const REVIEW_VERDICT: Readonly<Record<HumanReviewCause, Verdict>> = {
  conflict: {
    headline: "Kaynaklar bu IOC hakkında birbiriyle çelişiyor; bir uzmanın bakması gerekiyor.",
    meaning:
      "Bir kaynak zararlı derken başka bir kaynak güvenilir diyor. Risk score bu yüzden tek başına yanıltıcı olabilir.",
    advice: "Güvenli kabul etmeyin; bilgi güvenliği ekibinizden sonuca bakmasını isteyin.",
  },
  scanner: {
    headline: "Bu adres bilinen bir internet tarayıcısına ait; bir uzmanın bakması gerekiyor.",
    meaning:
      "Bu tür kuruluşlar internetteki sistemleri araştırma amacıyla düzenli olarak tarar. Bazı kaynaklar bu taramayı zararlı olarak işaretliyor. Tarama zararsız olabilir, ama bu tek başına güvenli olduğu anlamına gelmez.",
    advice: "Güvenli kabul etmeyin; bilgi güvenliği ekibinizden bu adresi beklediğiniz bir tarama olup olmadığına bakmasını isteyin.",
  },
  other: {
    headline: "Bu sonucu bir uzmanın gözden geçirmesi gerekiyor.",
    meaning: "Bulgular tek başına net bir karar vermeye yetmiyor. Risk score bu yüzden yanıltıcı olabilir.",
    advice: "Güvenli kabul etmeyin; bilgi güvenliği ekibinizden sonuca bakmasını isteyin.",
  },
};

/**
 * Sonucun sade anlatımı. Yalnızca backend'in verdiği seviye, kanıt kapsamı
 * ve test dosyası bayrağından seçilir; yeni bir eşik veya puan üretmez.
 */
function verdictFor(result: EnrichmentDTO): Verdict {
  const risk = result.risk;
  const level = verdictLevel(risk, result.completion);
  if (risk.is_known_test_file) {
    return {
      headline: "Bu, güvenlik yazılımlarını denemek için kullanılan zararsız bir test dosyası (ör. EICAR).",
      meaning:
        "Güvenlik ürünleri bu dosyayı bilerek “malicious” olarak işaretler; bu yüzden risk score yüksek görünebilir. Gerçek bir tehdit değildir.",
      advice:
        "Ek bir işlem gerekmez. Dosyayı beklenmedik bir yerde gördüyseniz bilgi güvenliği ekibinize sorabilirsiniz.",
    };
  }
  if (level === "UNKNOWN" && risk.evidence_status === "insufficient_data") {
    return {
      headline: "Bu IOC için yeterli bilgi alınamadı; sonuç bilinmiyor.",
      meaning:
        "Risk score'un düşük olması burada bilgi eksikliğinden kaynaklanır. Bu, IOC'nin güvenli olduğu anlamına gelmez.",
      advice:
        "Güvenli kabul etmeyin. Daha sonra yeniden analiz edin veya bilgi güvenliği ekibinize danışın.",
    };
  }
  switch (level) {
    case "CRITICAL":
    case "HIGH":
      return {
        headline:
          level === "CRITICAL"
            ? "Bu IOC threat intelligence kaynaklarında güçlü biçimde malicious etkinlikle ilişkilendiriliyor."
            : "Bu IOC threat intelligence kaynaklarında malicious etkinlikle ilişkilendiriliyor.",
        meaning:
          "Birden fazla bulgu, bu IOC'nin saldırı veya dolandırıcılık (ör. phishing) gibi zararlı amaçlarla kullanıldığına işaret ediyor.",
        advice:
          "Bu adresle veya dosyayla etkileşime girmeyin (bağlantıya tıklamayın, dosyayı açmayın) ve kurumunuzun bilgi güvenliği ekibine bildirin.",
      };
  }
  const review = humanReviewCause(result);
  if (review) return REVIEW_VERDICT[review];
  switch (level) {
    case "MEDIUM":
      return {
        headline: "Bu IOC için bazı suspicious işaretler bulundu.",
        meaning:
          "Bulgular kesin bir zararlı kararı için yeterli değil, ancak göz ardı edilmemeli.",
        advice:
          "Dikkatli olun. Emin değilseniz açmadan veya bağlanmadan önce bilgi güvenliği ekibinize danışın.",
      };
    case "LOW":
      return {
        headline: noKnownThreat(risk)
          ? "Sorgulanan provider'larda malicious olduğuna dair bir kanıt bulunamadı."
          : "Sorgulanan provider'larda belirgin bir tehdit bulunamadı.",
        meaning:
          "Bu, kesin olarak güvenli olduğu anlamına gelmez; yalnızca bilinen bir malicious kanıtın bulunmadığını gösterir.",
        advice:
          "Beklemediğiniz bir mesajda veya bağlantıda karşılaştıysanız yine de dikkatli olun; şüpheniz varsa bilgi güvenliği ekibinize danışın.",
      };
    default:
      return {
        headline: "Risk level belirlenemedi.",
        meaning: "Mevcut bulgular bir değerlendirme yapmaya yetmedi.",
        advice:
          "Güvenli kabul etmeyin; gerekirse yeniden analiz edin veya bilgi güvenliği ekibinize danışın.",
      };
  }
}

function dataBasis(result: EnrichmentDTO): string | null {
  const coverage = result.risk.provider_coverage;
  if (coverage && Number.isFinite(coverage.queried)) {
    if (coverage.queried === 0) return "Bu IOC type için sorgulanabilecek bir provider yoktu.";
    const parts = [
      `${coverage.queried} provider sorgulandı`,
      `${coverage.responded ?? 0} tanesi değerlendirilebilir bilgi döndürdü`,
    ];
    if ((coverage.failed ?? 0) > 0) parts.push(`${coverage.failed} tanesine ulaşılamadı`);
    return `${parts.join(", ")}.`;
  }
  // Kapsam alanı yoksa yalnızca sağlayıcı durumlarından sayılır.
  if (result.providers.length === 0) return null;
  const answered = result.providers.filter((p) => {
    const outcome = providerStatusInfo(p, result.completion).outcome;
    return outcome === "responded" || outcome === "no_record";
  }).length;
  return `${result.providers.length} provider'dan ${answered} tanesi yanıt verdi.`;
}

function EverydayResultSummary({ result, showIndicator }: { result: EnrichmentDTO; showIndicator: boolean }) {
  const verdict = verdictFor(result);
  const level = verdictLevel(result.risk, result.completion);
  const basis = dataBasis(result);
  const partial = result.risk.evidence_status === "partial";

  return (
    <Card title="Sonuç özeti">
      {showIndicator ? (
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="text-xs text-slate-400">İncelenen IOC · {plainIocType(result.ioc_type)}</p>
            <p className="mt-0.5 break-all font-mono text-lg text-slate-100">
              {/* Bidi/kontrol karakterleri görünür işaretlere çevrilir; kopyalanan değer ham kalır. */}
              {revealInvisible(result.ioc)}
            </p>
          </div>
          <CopyButton value={result.ioc} label="Kopyala" />
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-3">
        <RiskLevelBadge level={level} label={`Risk level: ${LEVEL_PLAIN[level]}`} />
        <span className="font-mono text-sm text-slate-300">
          {Math.round(result.risk.score)}/100
        </span>
      </div>

      <p className="mt-3 text-base font-semibold text-slate-100" data-testid="everyday-headline">
        {verdict.headline}
      </p>

      <dl className="mt-3 space-y-2 text-sm">
        <div>
          <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">
            Ne anlama geliyor?
          </dt>
          <dd className="text-slate-300">
            {verdict.meaning}
            {partial
              ? " Bazı provider'lara ulaşılamadığı için sonuç eksik veriye dayanıyor."
              : ""}
          </dd>
        </div>
        {basis ? (
          <div>
            <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">
              Neye dayanıyor?
            </dt>
            <dd className="text-slate-300">{basis}</dd>
          </div>
        ) : null}
        <div>
          <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">
            Ne yapabilirsiniz?
          </dt>
          <dd className="text-slate-300">
            {verdict.advice}
            <span className="mt-0.5 block text-xs text-slate-500">
              Genel öneri; risk level'a göre verilir.
            </span>
          </dd>
        </div>
      </dl>
    </Card>
  );
}

function TopContributors({ risk }: { risk: RiskDTO }) {
  const entries = Object.entries(risk.breakdown ?? {})
    .filter(([, points]) => Number.isFinite(points) && points > 0)
    .sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) return null;
  return (
    <div className="rounded-md border border-surface-border bg-surface p-3">
      <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
        Risk score'u en çok etkileyen provider'lar
      </h3>
      <ul className="mt-2 space-y-1 text-sm">
        {entries.map(([id, points]) => (
          <li key={id} className="flex justify-between gap-2 text-slate-300">
            <span>{PROVIDER_LABELS[id] ?? id}</span>
            <span className="font-mono">+{Math.round(points)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function EverydayRiskAssessment({ result }: { result: EnrichmentDTO }) {
  return (
    <Card title="Risk değerlendirmesi">
      <p className="mb-3 text-xs text-slate-400">
        Bu bölüm sabit kurallarla (deterministic) hesaplanır; yapay zekâ yorumundan bağımsızdır.
      </p>
      <div className="space-y-3">
        <ScoreConfidencePanel risk={result.risk} audience="everyday" completion={result.completion} />
        <CoveragePanel risk={result.risk} audience="everyday" meta={result.meta} />
        <TopContributors risk={result.risk} />
      </div>
    </Card>
  );
}

function EverydayAiNote({ analysis }: { analysis: AIAnalysisDTO | null | undefined }) {
  const aiSummary = analysis?.source === "ai" ? analysis.summary?.trim() : "";
  if (!analysis || !aiSummary) {
    return (
      <p
        role="status"
        data-testid="everyday-ai-unavailable"
        className="rounded-md border border-surface-border bg-surface-raised px-4 py-3 text-xs text-slate-400"
      >
        Bu rapora yapay zekâ yorumu eklenmedi. Yukarıdaki değerlendirme kurallara (deterministic)
        dayalıdır ve yorum olmadan da eksiksizdir.
      </p>
    );
  }
  return (
    <div className="space-y-2" data-testid="everyday-ai">
      <p
        data-testid="everyday-ai-badge"
        className="inline-flex items-center rounded-sm border border-accent/40 bg-accent/10 px-2 py-0.5 text-xs font-medium text-accent"
      >
        Yapay zekâ tarafından yazıldı
      </p>
      <AIAnalysisPanel analysis={analysis} audience="everyday" />
      <p className="text-xs text-slate-500">
        Yapay zekâ yorumu risk score'un yerine geçmez ve hata içerebilir. Kanıt, yukarıdaki kurallara
        dayalı değerlendirme ve provider sonuçlarıdır.
      </p>
    </div>
  );
}

interface EverydayReportProps {
  result: EnrichmentDTO;
  /** False inside the result workspace, whose verdict hero already shows and copies the indicator. */
  showIndicator?: boolean;
}

export function EverydayReport({ result, showIndicator = true }: EverydayReportProps) {
  return (
    <div className="space-y-4" data-testid="everyday-report">
      {/* Section ids: the saved-report table of contents links to them. */}
      <div id="rapor-ozet" className="scroll-mt-4">
        <EverydayResultSummary result={result} showIndicator={showIndicator} />
        <div className="mt-4">
          <EverydayActions result={result} />
        </div>
      </div>
      <div id="rapor-risk" className="scroll-mt-4">
        <EverydayRiskAssessment result={result} />
      </div>
      <div id="rapor-provider" className="scroll-mt-4">
        <ProviderResults providers={result.providers} audience="everyday" completion={result.completion} />
      </div>
      {result.mitre.length > 0 ? (
        <div id="rapor-mitre" className="scroll-mt-4">
          <EverydayMitreSummary techniques={result.mitre} />
        </div>
      ) : null}
      <div id="rapor-ai" className="scroll-mt-4">
        <EverydayAiNote analysis={result.ai_analysis} />
      </div>
      {result.report_id ? (
        <Card title="Kaydedilmiş rapor">
          <Link
            to={`/reports/${result.report_id}`}
            className="inline-block text-sm text-accent hover:underline"
          >
            Raporu görüntüle
          </Link>
        </Card>
      ) : null}
    </div>
  );
}
