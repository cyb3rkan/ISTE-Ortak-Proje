/**
 * Deterministik risk bölümünün her iki görünümde ortak parçaları:
 *  - Risk score ile detection confidence'ı ayrı panellerde ve ayrı açıklamalarla
 *    gösterir (düşük score ≠ düşük confidence ≠ "güvenli").
 *  - Dil kuralı (tüm roller): anlatım Türkçe, teknik terimler İngilizce.
 *  - Sağlayıcı kapsamını (`RiskDTO.provider_coverage`) ve verinin zamanını
 *    (`EnrichmentDTO.meta.timestamp`, `meta.from_cache`) açıklar.
 * Hiçbir değer yeniden hesaplanmaz; yalnızca DTO alanları gösterilir.
 */

import { RiskGauge } from "@/components/risk/RiskGauge";
import { RiskLevelBadge } from "@/components/risk/RiskLevelBadge";
import type { CompletionDTO, RiskDTO } from "@/types/api";
import type { ReportAudience } from "./reportAudience";
import { formatTimestamp } from "./reportLanguage";
import { verdictLevel } from "@/lib/verdict";

export function ConfidenceBar({ value, label }: { value: number; label: string }) {
  const pct = Math.max(0, Math.min(100, Math.round(value * 100)));
  return (
    <div>
      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>{label}</span>
        <span className="font-mono text-base font-semibold text-grad-indigo">{pct}%</span>
      </div>
      <div className="mt-1 h-2 w-full overflow-hidden rounded-full bg-white/10">
        <div
          className="h-full rounded-full bar-grad-indigo"
          style={{ width: `${pct}%` }}
          role="progressbar"
          aria-label={label}
          aria-valuenow={pct}
          aria-valuemin={0}
          aria-valuemax={100}
        />
      </div>
    </div>
  );
}

/** Risk level etiketleri: teknik terim, İngilizce kod olarak gösterilir. */
export const LEVEL_PLAIN: Readonly<Record<string, string>> = {
  LOW: "LOW",
  MEDIUM: "MEDIUM",
  HIGH: "HIGH",
  CRITICAL: "CRITICAL",
  UNKNOWN: "UNKNOWN",
};

const EVIDENCE_STRENGTH_LABEL: Readonly<Record<string, string>> = {
  very_strong: "very strong",
  strong: "strong",
  moderate: "moderate",
  weak: "weak",
  none: "none",
};

interface PanelProps {
  risk: RiskDTO;
  audience: ReportAudience;
  /** Missing provider answers: a LOW waiting for VirusTotal is not settled. */
  completion?: CompletionDTO | null;
}

/** Risk score ve detection confidence — iki ayrı kavram, iki ayrı panel. */
export function ScoreConfidencePanel({ risk, audience, completion }: PanelProps) {
  const analyst = audience === "analyst";
  const level = verdictLevel(risk, completion);
  const strength = risk.evidence_strength ?? null;
  const confidenceLabel = analyst ? "Detection confidence (detection_confidence)" : "Detection confidence";

  return (
    <div className="grid grid-cols-1 gap-3 md:grid-cols-2" data-testid="score-confidence-panel">
      <section
        aria-label="Risk score"
        className="rounded-md border border-surface-border bg-surface p-3"
      >
        <h3 lang="en" className="text-xs font-semibold uppercase tracking-wide text-slate-400">
          Risk score{analyst ? " (score / level)" : ""}
        </h3>
        <div className="mt-2 flex flex-wrap items-center gap-4">
          <RiskGauge score={risk.score} level={level} />
          <div>
            <p className="text-xs text-slate-500">Risk level</p>
            <div className="mt-1">
              <RiskLevelBadge
                level={level}
                label={analyst ? undefined : LEVEL_PLAIN[level]}
              />
            </div>
          </div>
        </div>
        <p className="mt-2 text-xs text-slate-300">
          {analyst
            ? "Provider bulgularından deterministik kurallarla hesaplanan 0–100 risk score. Ne kadar malicious kanıt bulunduğunu ölçer; AI bu score'u değiştirmez."
            : "Provider bulgularından sabit kurallarla hesaplanan 0–100 arası risk score. Yükseldikçe zararlı olduğuna dair bulunan kanıt artar."}
        </p>
        {level === "LOW" || level === "UNKNOWN" ? (
          <p className="mt-1 text-xs text-slate-400" data-testid="low-score-note">
            Düşük risk score tek başına “güvenli” anlamına gelmez; yalnızca bulunan zararlı kanıtın
            az olduğunu gösterir.
          </p>
        ) : null}
      </section>

      <section
        aria-label={confidenceLabel}
        className="rounded-md border border-surface-border bg-surface p-3"
      >
        <h3 lang="en" className="text-xs font-semibold uppercase tracking-wide text-slate-400">
          Detection confidence
        </h3>
        <div className="mt-3">
          {risk.detection_confidence != null && Number.isFinite(risk.detection_confidence) ? (
            <ConfidenceBar value={risk.detection_confidence} label={confidenceLabel} />
          ) : (
            <p className="text-sm text-slate-400">Bu sonuçta detection confidence bildirilmedi.</p>
          )}
        </div>
        <p className="mt-2 text-xs text-slate-300">
          {analyst
            ? "Malicious tespitini destekleyen sinyallerin ne kadar güçlü ve birbirini doğrulayan olduğunu gösteren kural tabanlı bir ölçü. Risk score'dan ayrıdır; bir olasılık veya doğruluk oranı değildir ve istatistiksel olarak kalibre edilmemiştir."
            : "Zararlı olduğunu gösteren işaretlerin ne kadar güçlü ve birbirini doğruladığını gösterir. Risk score'dan ayrı bir ölçüdür; “sonucun doğru çıkma ihtimali” değildir."}
        </p>
        {strength && EVIDENCE_STRENGTH_LABEL[strength] ? (
          <p className="mt-1 text-xs text-slate-400">
            Evidence strength: {EVIDENCE_STRENGTH_LABEL[strength]}
            {analyst ? ` (evidence_strength: ${strength})` : ""}
          </p>
        ) : null}
      </section>
    </div>
  );
}

interface CoverageProps extends PanelProps {
  meta?: Record<string, unknown> | null;
}

/** Sağlayıcı kapsamı, eksik verinin etkisi ve verinin zamanı. */
export function CoveragePanel({ risk, audience, meta }: CoverageProps) {
  const analyst = audience === "analyst";
  const coverage = risk.provider_coverage ?? null;
  const unavailable = (risk.unavailable_providers ?? []).filter(
    (name) => typeof name === "string" && name.length > 0,
  );
  const when = formatTimestamp(meta?.timestamp);
  const fromCache = meta?.from_cache === true;

  const rows: Array<{ key: string; label: string; value: number | undefined }> = coverage
    ? [
        { key: "queried", label: analyst ? "Queried" : "Sorgulanan provider", value: coverage.queried },
        {
          key: "responded",
          label: analyst ? "Responded" : "Bulgu döndüren",
          value: coverage.responded,
        },
        { key: "not_found", label: analyst ? "Not found" : "Kayıt bulunamayan (not found)", value: coverage.not_found },
        { key: "failed", label: analyst ? "Failed" : "Ulaşılamayan", value: coverage.failed },
      ]
    : [];

  return (
    <section
      aria-label="Provider coverage"
      data-testid="coverage-panel"
      className="rounded-md border border-surface-border bg-surface p-3"
    >
      <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-400">
        {analyst ? "Provider coverage" : "Provider coverage — sonucun dayandığı veri"}
      </h3>
      {coverage ? (
        <dl className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-4">
          {rows.map((row) => (
            <div key={row.key} className="rounded-sm bg-surface-raised px-2 py-1.5">
              <dt className="text-[11px] text-slate-500">
                {row.label}
                {analyst ? <span className="sr-only"> ({row.key})</span> : null}
              </dt>
              <dd className="font-mono text-lg font-semibold text-grad-indigo">
                {Number.isFinite(row.value) ? row.value : "—"}
              </dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className="mt-2 text-sm text-slate-400">
          Provider coverage bu sonuçta bildirilmedi.
        </p>
      )}

      {unavailable.length > 0 ? (
        <p className="mt-2 text-xs text-slate-300">
          <span className="font-semibold text-risk-medium">
            <span aria-hidden>! </span>
            {analyst ? "Yanıt vermeyen provider: " : "Ulaşılamayan provider'lar: "}
          </span>
          {unavailable.join(", ")}
        </p>
      ) : null}

      <p className="mt-2 text-xs text-slate-400">
        {analyst
          ? "Failed (error, timeout, rate limit) provider'lar risk score'u artırmaz veya azaltmaz; yalnızca coverage'ı daraltır. Score, o provider'ların bulabileceği kanıtları içermez. “Not found” kanıt yokluğudur, benign kararı değildir."
          : "Ulaşılamayan provider'lar risk score'u yükseltmez veya düşürmez; ancak sonuç, o provider'ların bulabileceği bilgileri içermez. Kayıt bulunamaması da IOC'nin temiz olduğu anlamına gelmez."}
      </p>

      {when ? (
        <p className="mt-2 text-xs text-slate-400" data-testid="data-freshness">
          {analyst ? "Sonuç zamanı (meta.timestamp): " : "Verinin alındığı zaman: "}
          <span className="text-slate-200">{when}</span>
          {fromCache
            ? analyst
              ? " · cache'ten (from_cache) — provider'lar yeniden sorgulanmadı"
              : " · cache'ten gelen sonuç; provider'lar yeniden sorgulanmadı"
            : ""}
        </p>
      ) : null}
    </section>
  );
}
