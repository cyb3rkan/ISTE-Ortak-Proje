import { useMemo, useState } from "react";

import type { ProviderUsage } from "@/auth/usageApi";
import type { ProviderKeyGateState } from "@/hooks/useProviderKeyStatus";
import {
  MAX_BATCH_SIZE,
  parseBatchInput,
  validateBatch,
} from "@/lib/batch";
import { analyzeBatchLines, extractFromText, refang } from "@/lib/iocExtract";
import type { BatchLine, Extraction } from "@/lib/iocExtract";
import { IOC_GROUPS, IOC_KIND_LABEL, groupOf } from "@/lib/iocKind";
import type { IocGroup, IocKind } from "@/lib/iocKind";
import { estimateBatchSeconds, formatDuration } from "@/lib/completion";
import { CROWDSEC_BATCH_NOTICE_OVER, CROWDSEC_FREE_MONTHLY_QUERIES, crowdsecQueryCount } from "@/lib/crowdsec";
import { groupCoverage, verifiedProviderIds } from "@/lib/keyCoverage";
import { count, shortfalls } from "@/lib/usage";
import { IOC_TYPES } from "@/types/api";
import type { BatchEnrichRequest, IocType } from "@/types/api";

/** Files are read in the browser only; this keeps a dropped file from freezing it. */
const MAX_FILE_BYTES = 1024 * 1024;
const FILE_NAME_RE = /\.(txt|csv)$/i;

interface BatchFormProps {
  onSubmit: (payload: BatchEnrichRequest) => void;
  submitting: boolean;
  /** Analiz şu an yapılamaz (ör. doğrulanmış provider key yok); form gönderilmez. */
  blocked?: boolean;
  /** Engelin nedenini anlatan öğenin id'si (gönder düğmesine bağlanır). */
  blockedReasonId?: string;
  /** The user's provider-key state; drives the expected coverage line. */
  keyState?: ProviderKeyGateState;
  /** VirusTotal's requests per minute (GET /providers); shows the time estimate before starting. */
  vtRequestsPerMinute?: number | null;
  /** The user's provider usage; drives the "may not be enough" warning, which never blocks. */
  usage?: readonly ProviderUsage[] | null;
}

/** FileReader works in every browser (Blob.text() is newer and missing in jsdom). */
function readText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
    reader.onerror = () => reject(reader.error ?? new Error("read failed"));
    reader.readAsText(file);
  });
}

/** Rows shown in the preview; a pasted log can have thousands of lines. */
const MAX_PREVIEW_ROWS = 200;

/** What the extraction left out, so no address disappears silently. */
function leftOut({ skippedInternal, truncated }: Extraction): string {
  return [
    skippedInternal > 0
      ? ` ${skippedInternal} iç ağ veya ayrılmış adres atlandı (ör. 192.168.x.x, 127.0.0.1); bunlar kaynaklara gönderilmez.`
      : "",
    truncated ? " Metin çok uzun olduğu için sonu taranmadı; kalanını ayrıca yapıştırın." : "",
  ].join("");
}

interface FileStatus {
  tone: "ok" | "error";
  text: string;
}

const toolClass =
  "inline-flex items-center gap-1.5 rounded-lg border border-surface-border bg-white/[0.03] px-2.5 py-1.5 text-xs text-slate-300 transition hover:border-indigo-400/45 hover:text-slate-100 disabled:cursor-not-allowed disabled:opacity-50";

/** Canlı ayrıştırma geri bildirimli çoklu IOC analiz formu. */
export function BatchForm({
  onSubmit,
  submitting,
  blocked = false,
  blockedReasonId,
  keyState,
  vtRequestsPerMinute = null,
  usage = null,
}: BatchFormProps) {
  const [text, setText] = useState("");
  const [iocType, setIocType] = useState<IocType>("auto");
  const [useCache, setUseCache] = useState(true);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [fileStatus, setFileStatus] = useState<FileStatus | null>(null);
  const [dragging, setDragging] = useState(false);

  // Live parse so the user sees counts as they type.
  const parsed = useMemo(() => parseBatchInput(text), [text]);
  const lines = useMemo(() => analyzeBatchLines(text), [text]);
  const estimate = vtRequestsPerMinute ? estimateBatchSeconds(parsed.iocs, vtRequestsPerMinute) : 0;

  // Only a verified key is used in an analysis, so only then are queries spent.
  const crowdsecActive = keyState ? (verifiedProviderIds(keyState)?.has("crowdsec") ?? false) : false;
  const crowdsecQueries = crowdsecActive ? crowdsecQueryCount(parsed.iocs, iocType) : 0;
  const sendable = parsed.iocs.length <= MAX_BATCH_SIZE;
  const inUse = keyState ? verifiedProviderIds(keyState) : null;
  const short = sendable ? shortfalls(parsed.iocs, iocType, usage, inUse) : [];
  // The warning below says the same for CrowdSec with the real remainder.
  const showCrowdsecQuota =
    crowdsecQueries > CROWDSEC_BATCH_NOTICE_OVER && sendable && !short.some((s) => s.provider === "crowdsec");
  const submitNotes = [blocked ? blockedReasonId : null, showCrowdsecQuota ? "batch-crowdsec-quota" : null, short.length ? "batch-shortfall" : null].filter(Boolean).join(" ");

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    // The server refuses it too; this only spares a request that cannot work.
    if (blocked) return;
    const error = validateBatch(parsed);
    if (error) {
      setValidationError(error);
      return;
    }
    setValidationError(null);
    onSubmit({
      iocs: parsed.iocs,
      ioc_type: iocType,
      use_cache: useCache,
    });
  }

  async function loadFile(file: File | undefined) {
    if (!file) return;
    if (!FILE_NAME_RE.test(file.name)) {
      setFileStatus({ tone: "error", text: "Yalnızca .txt veya .csv dosyası yüklenebilir." });
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setFileStatus({ tone: "error", text: "Dosya çok büyük (en fazla 1 MB)." });
      return;
    }
    let content: string;
    try {
      content = await readText(file);
    } catch {
      setFileStatus({ tone: "error", text: "Dosya okunamadı." });
      return;
    }
    const existing = new Set(analyzeBatchLines(text).map((line) => line.value));
    const found = extractFromText(content);
    const added = found.iocs.filter((ioc) => !existing.has(ioc));
    if (added.length === 0) {
      setFileStatus({ tone: "error", text: `${file.name}: yeni IOC bulunamadı.${leftOut(found)}` });
      return;
    }
    setText((current) => [current.trim(), ...added].filter(Boolean).join("\n"));
    setFileStatus({ tone: "ok", text: `${file.name}: ${added.length} IOC eklendi.${leftOut(found)}` });
  }

  function extractText() {
    const found = extractFromText(text);
    // Nothing to replace the text with: keep it instead of emptying the box.
    if (found.iocs.length === 0) {
      setFileStatus({ tone: "error", text: `Metinde analiz edilecek IOC bulunamadı.${leftOut(found)}` });
      return;
    }
    setText(found.iocs.join("\n"));
    setFileStatus({ tone: "ok", text: `${found.iocs.length} IOC çıkarıldı.${leftOut(found)}` });
  }

  const overLimit = parsed.iocs.length > MAX_BATCH_SIZE;

  return (
    <form onSubmit={handleSubmit} className="space-y-4" noValidate>
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)]">
        <div className="min-w-0">
          <label
            htmlFor="batch-input"
            className="mb-1 block text-xs font-medium text-slate-400"
          >
            IOC listesi — her satıra bir IOC (en fazla {MAX_BATCH_SIZE}) ya da log, e-posta, rapor metni
          </label>
          <textarea
            id="batch-input"
            name="iocs"
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setFileStatus(null); // it described the previous text
            }}
            rows={10}
            spellCheck={false}
            placeholder={"8.8.8.8\nevil.example.com\nhttps://malicious.example/payload\n\n…ya da bir tehdit raporu yapıştırıp “Metinden IOC çıkar”a basın"}
            className="w-full resize-y rounded-xl border border-surface-border bg-surface px-3 py-2 font-mono text-sm text-slate-100 outline-hidden focus:border-accent/60"
          />
          <div className="mt-1 flex flex-wrap gap-4 text-xs text-slate-500">
            <span>
              Benzersiz IOC:{" "}
              <span
                className={
                  overLimit ? "font-semibold text-risk-critical" : "text-slate-300"
                }
              >
                {parsed.iocs.length}
              </span>
            </span>
            {parsed.duplicatesRemoved > 0 ? (
              <span>
                Yok sayılan tekrar:{" "}
                <span className="text-risk-medium">
                  {parsed.duplicatesRemoved}
                </span>
              </span>
            ) : null}
          </div>
          {estimate > 0 && parsed.iocs.length <= MAX_BATCH_SIZE ? (
            <p data-testid="batch-estimate" className="mt-2 text-xs text-slate-400">
              Tahmini süre: <span className="font-semibold text-slate-200">~{formatDuration(estimate)}</span>. İlk
              sonuçlar hemen gelir; VirusTotal dakikada {vtRequestsPerMinute} isteğe izin verdiği için eksikler sırayla
              tamamlanır.
            </p>
          ) : null}

          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!text.trim()}
              onClick={extractText}
              className={`${toolClass} border-indigo-400/45 bg-indigo-500/[0.14] text-indigo-100`}
            >
              Metinden IOC çıkar
            </button>
            <button type="button" disabled={!text.trim()} onClick={() => setText(refang(text))} className={toolClass}>
              Defang düzelt
            </button>
            <button
              type="button"
              disabled={!text.trim()}
              onClick={() =>
                setText(
                  text
                    .split(/\r?\n/)
                    .filter((line) => !line.trim() || analyzeBatchLines(line)[0]?.kind)
                    .join("\n")
                    .replace(/\n{2,}/g, "\n")
                    .trim(),
                )
              }
              className={toolClass}
            >
              Geçersizleri kaldır
            </button>
            <button
              type="button"
              disabled={!text}
              onClick={() => {
                setText("");
                setFileStatus(null);
              }}
              className={toolClass}
            >
              Temizle
            </button>
          </div>

          <div
            data-testid="batch-dropzone"
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              void loadFile(e.dataTransfer?.files?.[0]);
            }}
            className={`mt-3 rounded-xl border border-dashed px-3 py-2.5 text-center text-xs transition ${
              dragging ? "border-indigo-400/70 bg-indigo-500/10 text-indigo-100" : "border-surface-border text-slate-400"
            }`}
          >
            .txt / .csv dosyasını buraya sürükleyin ya da{" "}
            <label
              htmlFor="batch-file"
              className="cursor-pointer font-medium text-indigo-300 hover:underline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-indigo-300"
            >
              dosya seçin
              <input
                id="batch-file"
                type="file"
                accept=".txt,.csv,text/plain,text/csv"
                className="sr-only"
                onChange={(e) => {
                  void loadFile(e.target.files?.[0]);
                  e.target.value = ""; // the same file can be chosen again
                }}
              />
            </label>{" "}
            — dosya tarayıcıda okunur, sunucuya yüklenmez.
          </div>
          {fileStatus ? (
            <p
              data-testid="batch-file-status"
              role="status"
              className={`mt-1.5 text-xs ${fileStatus.tone === "ok" ? "text-green-300" : "text-risk-high"}`}
            >
              {fileStatus.text}
            </p>
          ) : null}
        </div>

        <BatchPreview lines={lines} count={parsed.iocs.length} />
      </div>

      {short.length ? (
        <div
          id="batch-shortfall"
          data-testid="batch-shortfall"
          className="rounded-xl border border-yellow-400/25 bg-yellow-400/[0.06] px-3 py-2 text-xs leading-relaxed text-yellow-100"
        >
          <p className="font-semibold">Kalan kota bu analize yetmeyebilir:</p>
          <ul className="my-1 list-disc pl-4">
            {short.map((s) => (
              <li key={s.provider}>
                <span lang="en">{s.name}</span>: yaklaşık {count(s.needed)} sorgu gerekiyor, {count(s.remaining)} kaldı
              </li>
            ))}
          </ul>
          <p>
            Bu bir tahmindir (IOC başına bir sorgu); analizi yine de başlatabilirsiniz.
            {useCache ? " Önbellekte yanıtı olan IOC'ler sorgu harcamaz." : ""}
          </p>
        </div>
      ) : null}
      {showCrowdsecQuota ? (
        <p
          id="batch-crowdsec-quota"
          data-testid="batch-crowdsec-quota"
          className="rounded-xl border border-yellow-400/25 bg-yellow-400/[0.06] px-3 py-2 text-xs leading-relaxed text-yellow-100"
        >
          Bu analiz {useCache ? "en fazla " : ""}
          <b className="font-semibold">{crowdsecQueries} CrowdSec sorgusu</b> harcar (IP başına bir sorgu). Ücretsiz
          anahtarın kotası ayda {CROWDSEC_FREE_MONTHLY_QUERIES} sorgudur.
          {useCache ? " Önbellekte yanıtı olan IP'ler sorgu harcamaz." : ""}
        </p>
      ) : null}

      <div className="flex flex-wrap items-end gap-4">
        <div>
          <label
            htmlFor="batch-ioc-type"
            className="mb-1 block text-xs font-medium text-slate-400"
          >
            Tür
          </label>
          <select
            id="batch-ioc-type"
            value={iocType}
            onChange={(e) => setIocType(e.target.value as IocType)}
            className="rounded-md border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 outline-hidden focus:border-accent/60"
          >
            {IOC_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </div>

        <label className="flex items-center gap-2 pb-2 text-sm text-slate-300">
          <input
            type="checkbox"
            checked={useCache}
            onChange={(e) => setUseCache(e.target.checked)}
            className="h-4 w-4 rounded-sm border-surface-border bg-surface accent-accent"
          />
          Cache kullan
        </label>

        {keyState ? <CoverageLine lines={lines} keyState={keyState} /> : null}

        <button
          type="submit"
          disabled={submitting || blocked}
          aria-describedby={submitNotes || undefined}
          data-testid="batch-submit"
          className="ml-auto rounded-xl px-4 py-2 text-sm font-semibold disabled:cursor-not-allowed disabled:opacity-50 bg-[linear-gradient(135deg,#6366f1,#4f46e5)] text-white shadow-[0_6px_20px_rgb(79_70_229/0.3)] hover:brightness-110 transition"
        >
          {submitting
            ? "Analiz ediliyor…"
            : parsed.iocs.length
              ? `Analiz Et (${parsed.iocs.length} IOC)`
              : "Analiz Et"}
        </button>
      </div>

      {validationError ? (
        <p role="alert" className="text-sm text-risk-critical">
          {validationError}
        </p>
      ) : null}
    </form>
  );
}

function lineTag(line: BatchLine): { text: string; className: string } {
  if (line.duplicate) return { text: "tekrar · atlandı", className: "bg-slate-400/10 text-slate-400" };
  if (!line.kind) return { text: "tanınmadı", className: "bg-red-400/[0.14] text-red-300" };
  const label = IOC_KIND_LABEL[line.kind];
  return line.refanged
    ? { text: `${label} · düzeltildi`, className: "bg-yellow-400/[0.12] text-yellow-300" }
    : { text: label, className: "bg-indigo-500/[0.14] text-indigo-200" };
}

/** Live per-line preview: what is sent, corrected, skipped or not recognised. */
function BatchPreview({ lines, count }: { lines: readonly BatchLine[]; count: number }) {
  const kinds = new Map<IocKind, number>();
  for (const line of lines) {
    if (line.kind && !line.duplicate) kinds.set(line.kind, (kinds.get(line.kind) ?? 0) + 1);
  }
  const over = count > MAX_BATCH_SIZE;
  const unrecognised = lines.filter((line) => !line.kind && !line.duplicate).length;
  let n = 0;
  return (
    <section aria-labelledby="batch-preview-title" className="min-w-0 rounded-xl border border-surface-border bg-black/10 p-3">
      <div className="flex items-baseline justify-between text-xs text-slate-400">
        <h3 id="batch-preview-title" className="font-medium">Analize girecek</h3>
        <span data-testid="batch-count">
          <b className={`text-lg font-bold ${over ? "text-risk-critical" : "text-slate-100"}`}>{count}</b> / {MAX_BATCH_SIZE}
        </span>
      </div>
      <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-white/10" aria-hidden="true">
        <div
          className={`h-full rounded-full ${over ? "bg-risk-critical" : "bg-[linear-gradient(90deg,#818cf8,#22d3ee)]"}`}
          style={{ width: `${Math.min(100, (count / MAX_BATCH_SIZE) * 100)}%` }}
        />
      </div>
      {kinds.size > 0 ? (
        <div className="mt-2.5 flex flex-wrap gap-1.5">
          {[...kinds].map(([kind, k]) => (
            <span key={kind} className="rounded-full border border-indigo-400/20 bg-indigo-500/10 px-2 py-0.5 text-[11px] text-indigo-200">
              {IOC_KIND_LABEL[kind]} · {k}
            </span>
          ))}
        </div>
      ) : null}
      {lines.length === 0 ? (
        <p className="mt-3 text-xs text-slate-500">
          Yapıştırdığınız satırlar burada türleriyle görünür; tekrarlar ve tanınmayanlar işaretlenir.
        </p>
      ) : (
        <ol className="mt-2.5 max-h-64 overflow-y-auto border-t border-surface-border/60">
          {lines.slice(0, MAX_PREVIEW_ROWS).map((line, i) => {
            const tag = lineTag(line);
            const number = line.duplicate ? "" : String(++n);
            return (
              <li
                key={`${i}-${line.value}`}
                data-testid="batch-preview-row"
                className="grid grid-cols-[1.5rem_minmax(0,1fr)_auto] items-center gap-2 border-b border-surface-border/40 py-1.5 text-xs"
              >
                <span className="text-right text-[11px] text-slate-600">{number}</span>
                <span
                  className={`truncate font-mono ${line.duplicate || !line.kind ? "text-slate-500 line-through" : "text-slate-200"}`}
                  title={line.value}
                >
                  {line.value}
                </span>
                <span data-testid="batch-preview-tag" className={`rounded-md px-1.5 py-0.5 text-[10.5px] ${tag.className}`}>
                  {tag.text}
                </span>
              </li>
            );
          })}
        </ol>
      )}
      {lines.length > MAX_PREVIEW_ROWS ? (
        <p data-testid="batch-preview-more" className="mt-2 text-xs text-slate-400">
          … ve {(lines.length - MAX_PREVIEW_ROWS).toLocaleString("tr-TR")} satır daha
        </p>
      ) : null}
      {unrecognised > 0 ? (
        <p data-testid="batch-unrecognised-hint" className="mt-2.5 rounded-lg border border-yellow-400/25 bg-yellow-400/[0.07] px-2.5 py-2 text-xs text-yellow-200">
          {unrecognised} satır tanınmadı; olduğu gibi gönderilirse sunucu reddedebilir. Metin
          yapıştırdıysanız “Metinden IOC çıkar”, değilse “Geçersizleri kaldır” kullanın.
        </p>
      ) : null}
    </section>
  );
}

/** Expected coverage for each IOC type present in the list. */
function CoverageLine({ lines, keyState }: { lines: readonly BatchLine[]; keyState: ProviderKeyGateState }) {
  const verified = verifiedProviderIds(keyState);
  const groups = new Set<IocGroup>();
  for (const line of lines) if (line.kind && !line.duplicate) groups.add(groupOf(line.kind));
  if (!verified || groups.size === 0) return null;
  const parts = IOC_GROUPS.filter((g) => groups.has(g.group)).map((g) => ({
    label: g.label,
    ...groupCoverage(g.group, verified),
  }));
  return (
    <p data-testid="batch-coverage" className="pb-2.5 text-xs text-slate-400">
      Kaynak kapsamı:{" "}
      {parts.map((p, i) => (
        <span key={p.label}>
          {i > 0 ? " · " : null}
          {p.ready === 0 ? (
            <span className="text-yellow-300">
              {p.label} {p.ready}/{p.total} → sonuç alınamaz
            </span>
          ) : (
            <span>
              {p.label} {p.ready}/{p.total}
            </span>
          )}
        </span>
      ))}
    </p>
  );
}
