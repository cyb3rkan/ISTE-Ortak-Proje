import { Card } from "@/components/common/Card";
import { CoveragePanel, ScoreConfidencePanel } from "@/components/report/RiskExplainers";
import { ScoreBreakdown } from "@/components/risk/ScoreBreakdown";
import { toDisplayString } from "@/lib/safeRender";
import type { CompletionDTO, RiskDTO } from "@/types/api";

const EVIDENCE_LABEL: Record<string, string> = {
  very_strong: "Güçlü doğrulanmış malicious reputation kanıtı.",
  strong: "Güçlü malicious reputation kanıtı.",
  moderate: "Orta seviyede kanıt — inceleme önerilir.",
  weak: "Zayıf kanıt — tek kaynaklı veya doğrulanmamış istihbarat bahsi.",
  none: "Herhangi bir reputation kanıtı bulunamadı.",
};

const EVIDENCE_CLASS: Record<string, string> = {
  very_strong: "border-risk-critical/40 bg-risk-critical/10 text-risk-critical",
  strong: "border-risk-high/40 bg-risk-high/10 text-risk-high",
  moderate: "border-risk-medium/40 bg-risk-medium/10 text-risk-medium",
  weak: "border-slate-700/40 bg-slate-700/10 text-slate-300",
  none: "border-slate-700/40 bg-slate-700/10 text-slate-400",
};

// Human-readable labels for URL pattern signal tokens. Unknown tokens
// fall back to the raw (escaped) string so the UI never silently drops
// signals — useful when the backend adds new tokens before the frontend
// is redeployed.
const URL_PATTERN_LABEL: Record<string, string> = {
  ip_based_url: "IP-based URL",
  non_standard_port: "Non-standard port",
  script_payload: "Script payload",
  suspicious_path: "Suspicious path",
  plain_http_ip: "Plain HTTP + IP",
  short_exec_path: "Short executable path",
  benign_host: "Benign host",
};

// Category badge styling: any token that contains "infection" or matches
// the obvious malicious families gets the risk-high palette.
const CATEGORY_LABEL: Record<string, string> = {
  "known infection source": "Known infection source",
  malware: "Malware",
  phishing: "Phishing",
  fraud: "Fraud",
  malicious: "Malicious",
  botnet: "Botnet",
  "command and control": "Command & Control",
  c2: "C2",
  exploit: "Exploit",
  trojan: "Trojan",
  downloader: "Downloader",
  suspicious: "Suspicious",
  "newly registered": "Newly registered",
  parked: "Parked",
  "dynamic dns": "Dynamic DNS",
  anonymizer: "Anonymizer",
};

// Human-readable labels for the applied-floor tokens the scorer surfaces.
// Unknown tokens fall back to the raw escaped string so a future backend
// token never silently disappears.
const APPLIED_FLOOR_LABEL: Record<string, string> = {
  hash_evidence_floor: "Hash evidence floor",
  known_infection_source_category: "Category: known infection source",
  phishing_fraud_category: "Category: phishing / fraud",
  malware_family_category: "Category: malware family",
  suspicious_or_newly_registered_category: "Category: suspicious / newly registered",
  vt_suspicious_engines: "VirusTotal: suspicious engines",
  vt_detection_floor_45: "VirusTotal floor 45",
  vt_detection_floor_60: "VirusTotal floor 60",
  vt_detection_floor_70: "VirusTotal floor 70",
  otx_pulses_corroboration: "OTX pulse corroboration",
  otx_pulses_high: "OTX pulse (high)",
  download_path: "Download path",
  binary_content_type: "Binary content-type",
  download_binary_content_type: "Download path + binary content-type",
  known_infection_plus_vt_floor: "Known infection + VT floor",
  phishing_fraud_plus_vt_floor: "Phishing/fraud + VT floor",
  phishing_otx_corroboration_floor: "Phishing + OTX corroboration",
  urlhaus_payload_pattern_floor: "URLhaus payload pattern floor",
  network_vt_floor: "IP/domain VirusTotal floor",
  urlhaus_plus_vt_floor: "URLhaus + VT floor",
  benign_host_allowlist: "Benign host allowlist",
};

/**
 * Kanıt kapsamı uyarısı. Skor/seviye değişmez; ancak hiçbir provider veri
 * döndürmediğinde 0/LOW sonucunun "temiz" olarak okunmasını engeller ve
 * provider erişim hatalarını tehdit değerlendirmesinden ayırır.
 */
function EvidenceStatusBanner({ risk }: { risk: RiskDTO }) {
  const status = risk.evidence_status;
  const coverage = risk.provider_coverage ?? null;
  const unavailable = (risk.unavailable_providers ?? []).filter(
    (name) => typeof name === "string" && name.length > 0,
  );

  if (status === "insufficient_data") {
    // Neden veri yok? "Hiç provider sorgulanmadı" (yapılandırılmamış /
    // desteklenmeyen tür), "provider'lar yanıt vermedi" ve "provider'lar
    // kayıt bulamadı" farklı durumlardır.
    const notFound = coverage?.not_found ?? 0;
    let detail: string;
    if (coverage?.queried === 0) {
      detail =
        "Bu IOC türü için sorgulanabilecek yapılandırılmış provider yok; analiz yapılamadı";
    } else if (unavailable.length > 0) {
      // Some providers may still have answered (e.g. OTX) without enough evidence for a verdict.
      const responded = coverage?.responded ?? 0;
      detail =
        (responded > 0
          ? `${responded} provider yanıt verdi ama karar için yeterli kanıt yok — yanıt vermedi: ${unavailable.join(", ")}`
          : `Hiçbir provider kullanılabilir sonuç döndürmedi — yanıt vermedi: ${unavailable.join(", ")}`) +
        (notFound > 0 ? `; ${notFound} provider kayıt bulamadı` : "");
    } else if (notFound > 0 && (coverage?.responded ?? 0) > 0) {
      detail = `${coverage?.responded} provider yanıt verdi ama karar için yeterli kanıt yok; ${notFound} provider kayıt bulamadı`;
    } else if (notFound > 0) {
      detail = `Sorgulanan ${notFound} provider bu IOC için kayıt bulamadı (kanıt yok)`;
    } else if ((coverage?.responded ?? 0) > 0) {
      detail = `${coverage?.responded} provider yanıt verdi ama karar için yeterli kanıt yok`;
    } else {
      detail = "Hiçbir provider bu IOC için kullanılabilir sonuç döndürmedi";
    }
    return (
      <div
        role="status"
        data-testid="evidence-status-banner"
        data-status={status}
        className="mb-4 flex items-start gap-2 rounded-md border border-risk-medium/40 bg-risk-medium/10 px-3 py-2.5"
      >
        <span className="text-risk-medium" aria-hidden>
          ⚠
        </span>
        <div>
          <p className="text-sm font-semibold text-risk-medium">
            Yetersiz veri — değerlendirme yapılamadı
          </p>
          <p className="text-xs text-slate-300">
            {detail}. Gösterilen düşük skor kanıt yokluğunu yansıtır; IOC'nin
            güvenli olduğu anlamına gelmez.
          </p>
        </div>
      </div>
    );
  }

  if (status === "partial") {
    const ratio =
      coverage && Number.isFinite(coverage.responded) && Number.isFinite(coverage.queried)
        ? `${coverage.responded}/${coverage.queried} provider yanıt verdi. `
        : "";
    return (
      <div
        role="status"
        data-testid="evidence-status-banner"
        data-status={status}
        className="mb-4 flex items-start gap-2 rounded-md border border-slate-600/50 bg-slate-700/20 px-3 py-2.5"
      >
        <span className="text-slate-300" aria-hidden>
          ⓘ
        </span>
        <p className="text-xs text-slate-300">
          <span className="font-semibold text-slate-200">Kısmi kapsam: </span>
          {ratio}
          {unavailable.length > 0
            ? `Erişilemeyen provider'lar (${unavailable.join(", ")}) değerlendirmeye katılmadı; `
            : ""}
          provider erişim hataları risk skorunu artırmaz veya azaltmaz.
        </p>
      </div>
    );
  }

  return null;
}

/**
 * Tam kapsam + hiç kanıt yok: düşük skorun "temiz" değil "kanıt yok" olduğunu
 * söyler. Kapsam kısmi/yetersizse yukarıdaki banner bunu zaten anlatır.
 */
function NoEvidenceNote({ risk }: { risk: RiskDTO }) {
  if (risk.evidence_status !== "complete" || risk.evidence_strength !== "none") {
    return null;
  }
  const responded = risk.provider_coverage?.responded;
  return (
    <p
      role="status"
      data-testid="no-evidence-note"
      className="mb-4 rounded-md border border-slate-700/40 bg-slate-700/10 px-3 py-2 text-xs text-slate-300"
    >
      <span className="font-semibold text-slate-200">Kanıt yok: </span>
      {Number.isFinite(responded)
        ? `Yanıt veren ${responded} provider'da`
        : "Yanıt veren provider'larda"}{" "}
      zararlı kanıt bulunamadı. Bu bir "temiz" kararı değildir; yalnızca bilinen
      bir kanıtın olmadığını gösterir.
    </p>
  );
}

interface RiskSummaryCardProps {
  risk: RiskDTO;
  /** `EnrichmentDTO.meta` — sonuç zamanı ve önbellek bilgisi için. */
  meta?: Record<string, unknown> | null;
  /** `EnrichmentDTO.completion` — eksik provider yanıtları. */
  completion?: CompletionDTO | null;
}

/** Analist görünümünün deterministik risk değerlendirmesi (raporun ana bölümü). */
export function RiskSummaryCard({ risk, meta = null, completion = null }: RiskSummaryCardProps) {
  const strength = risk.evidence_strength ?? null;
  const showStrength =
    strength != null && strength !== "none" && EVIDENCE_LABEL[strength];

  const urlSignals = (risk.url_pattern_signals ?? []).filter(
    (token) => typeof token === "string" && token.length > 0,
  );
  const suspiciousCategories = (risk.suspicious_categories ?? []).filter(
    (token) => typeof token === "string" && token.length > 0,
  );

  return (
    <Card title="Deterministik risk değerlendirmesi">
      <EvidenceStatusBanner risk={risk} />
      <NoEvidenceNote risk={risk} />

      {risk.is_known_test_file ? (
        <div
          role="status"
          data-testid="known-test-file-banner"
          className="mb-4 flex items-start gap-2 rounded-md border border-accent/40 bg-accent/10 px-3 py-2.5"
        >
          <span className="text-accent" aria-hidden>
            ⓘ
          </span>
          <div>
            <p className="text-sm font-semibold text-accent">
              Bilinen test dosyası:{" "}
              {risk.test_file_family
                ? `${risk.test_file_family} anti-malware test örneği`
                : "anti-malware test örneği"}
            </p>
            <p className="text-xs text-slate-300">
              {risk.operational_risk_note ??
                "Tasarım gereği güvenlidir — detection pipeline doğrulaması için AV engine'leri tarafından yaygın olarak işaretlenir."}
            </p>
          </div>
        </div>
      ) : null}

      {showStrength ? (
        <div
          role="status"
          data-testid="evidence-strength-banner"
          data-strength={strength ?? undefined}
          className={`mb-4 inline-flex items-center gap-2 rounded-md border px-2.5 py-1 text-xs font-medium ${EVIDENCE_CLASS[strength!] ?? EVIDENCE_CLASS.moderate}`}
        >
          <span aria-hidden>●</span>
          <span>{EVIDENCE_LABEL[strength!]}</span>
        </div>
      ) : null}

      <div className="space-y-3">
        <ScoreConfidencePanel risk={risk} audience="analyst" completion={completion} />
        <CoveragePanel risk={risk} audience="analyst" meta={meta} />
      </div>

      {risk.reasons.length > 0 ? (
        <div className="mt-5">
          <p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-slate-400">
            Puanı destekleyen bulgular (reasons)
          </p>
          <ul className="space-y-1.5">
            {risk.reasons.map((reason, i) => (
              <li
                key={i}
                className="flex gap-2 rounded-md bg-surface px-3 py-1.5 text-sm text-slate-300"
              >
                <span className="text-accent" aria-hidden>
                  ▸
                </span>
                {/* Düz metin — React bunu escape eder. */}
                <span className="wrap-break-word">{toDisplayString(reason)}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {urlSignals.length > 0 ? (
        <div
          className="mt-5"
          data-testid="url-pattern-signals"
        >
          <p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-slate-400">
            URL pattern sinyalleri
          </p>
          <ul className="flex flex-wrap gap-1.5">
            {urlSignals.map((token, i) => (
              <li
                key={i}
                data-testid="url-pattern-badge"
                data-token={token}
                className="rounded-sm border border-risk-medium/40 bg-risk-medium/10 px-2 py-0.5 text-xs font-medium text-risk-medium"
              >
                {/* React escapes text content — never use dangerouslySetInnerHTML. */}
                {URL_PATTERN_LABEL[token] ?? token}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {suspiciousCategories.length > 0 ? (
        <div
          className="mt-4"
          data-testid="suspicious-categories"
        >
          <p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-slate-400">
            Provider kategori sinyalleri
          </p>
          <ul className="flex flex-wrap gap-1.5">
            {suspiciousCategories.map((token, i) => (
              <li
                key={i}
                data-testid="suspicious-category-badge"
                data-category={token}
                className="rounded-sm border border-risk-high/40 bg-risk-high/10 px-2 py-0.5 text-xs font-medium text-risk-high"
              >
                {CATEGORY_LABEL[token] ?? token}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="mt-5">
        <p className="mb-1.5 text-xs font-medium uppercase tracking-wide text-slate-400">
          Skor dağılımı
        </p>
        <ScoreBreakdown risk={risk} />

        {risk.calibration_note ? (
          <p
            data-testid="calibration-note"
            className="mt-2 text-xs text-slate-400"
          >
            {risk.calibration_note}
          </p>
        ) : null}

        {Array.isArray(risk.applied_floors) && risk.applied_floors.length > 0 ? (
          <div
            data-testid="applied-floors"
            className="mt-3"
          >
            <p className="mb-1 text-[11px] font-medium uppercase tracking-wide text-slate-500">
              Uygulanan deterministic kurallar
            </p>
            <ul className="flex flex-wrap gap-1.5">
              {risk.applied_floors.map((token, i) => (
                <li
                  key={i}
                  data-testid="applied-floor-badge"
                  data-token={token}
                  className="rounded-sm border border-slate-700/40 bg-slate-700/20 px-2 py-0.5 text-[11px] font-medium text-slate-300"
                >
                  {APPLIED_FLOOR_LABEL[token] ?? token}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </Card>
  );
}