import { toDisplayString } from "@/lib/safeRender";

/**
 * Yönetici hesaplarına teknik raporun altında gösterilen operasyon bilgisi.
 *
 * Veri sunucunun `meta.admin` bloğundan gelir; backend bu bloğu yalnızca
 * `admin` rolüne gönderir. Blok yoksa veya biçimi beklenmedikse panel
 * gösterilmez. Hiçbir değer HTML olarak yorumlanmaz; key materyali bu blokta
 * yoktur (yalnızca provider adları).
 */

type UnknownRecord = Readonly<Record<string, unknown>>;

function isRecord(value: unknown): value is UnknownRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function numberEntries(value: unknown): Array<[string, number]> {
  if (!isRecord(value)) return [];
  return Object.entries(value).filter(
    (entry): entry is [string, number] => typeof entry[1] === "number" && Number.isFinite(entry[1]),
  );
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

function ms(value: number): string {
  return `${Math.round(value * 10) / 10} ms`;
}

interface AdminOperationsPanelProps {
  block: unknown;
}

export function AdminOperationsPanel({ block }: AdminOperationsPanelProps) {
  if (!isRecord(block)) return null;

  const timings = numberEntries(block.provider_timings_ms).sort((a, b) => b[1] - a[1]);
  const statuses = numberEntries(block.provider_status_counts);
  const ownKeys = stringList(block.providers_with_own_key);
  const total = typeof block.execution_time_ms === "number" ? block.execution_time_ms : null;
  const fromCache = block.from_cache === true;
  const cachedAt = typeof block.cached_at === "string" ? block.cached_at : null;
  const requestId = typeof block.request_id === "string" ? block.request_id : null;

  return (
    <section
      aria-label="Yönetim bilgisi"
      data-testid="admin-operations"
      className="mt-4 rounded-lg border border-accent/30 bg-surface-raised"
    >
      <header className="border-b border-surface-border px-4 py-3">
        <h2 className="text-sm font-semibold text-slate-200">Yönetim bilgisi</h2>
        <p className="mt-0.5 text-xs text-slate-500">
          Yalnızca yönetici hesaplarına gösterilir.
        </p>
      </header>
      <dl className="grid gap-x-6 gap-y-3 p-4 text-sm sm:grid-cols-2">
        <div>
          <dt className="text-xs uppercase tracking-wide text-slate-500">Toplam süre</dt>
          <dd className="font-mono text-slate-200">{total !== null ? ms(total) : "—"}</dd>
        </div>
        <div>
          <dt className="text-xs uppercase tracking-wide text-slate-500">Cache</dt>
          <dd className="text-slate-200">
            {fromCache ? "Kişisel cache'ten" : "Provider'lar sorgulandı"}
            {cachedAt ? (
              <span className="block font-mono text-xs text-slate-500">
                {toDisplayString(cachedAt)}
              </span>
            ) : null}
          </dd>
        </div>
        <div>
          <dt className="text-xs uppercase tracking-wide text-slate-500">
            Hesabın kendi key'iyle sorgulanan provider'lar
          </dt>
          <dd className="text-slate-200">
            {ownKeys.length > 0 ? ownKeys.map((p) => toDisplayString(p)).join(", ") : "—"}
          </dd>
        </div>
        <div>
          <dt className="text-xs uppercase tracking-wide text-slate-500">Provider sonuçları</dt>
          <dd className="text-slate-200">
            {statuses.length > 0
              ? statuses.map(([status, n]) => `${toDisplayString(status)}: ${n}`).join(" · ")
              : "—"}
          </dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="text-xs uppercase tracking-wide text-slate-500">Provider yanıt süreleri</dt>
          <dd>
            {timings.length > 0 ? (
              <ul className="mt-1 space-y-0.5 font-mono text-xs text-slate-300">
                {timings.map(([name, value]) => (
                  <li key={name}>
                    {toDisplayString(name)}: {ms(value)}
                  </li>
                ))}
              </ul>
            ) : (
              <span className="text-slate-500">—</span>
            )}
          </dd>
        </div>
        {requestId ? (
          <div className="sm:col-span-2">
            <dt className="text-xs uppercase tracking-wide text-slate-500">request_id</dt>
            <dd className="font-mono text-xs text-slate-400">{toDisplayString(requestId)}</dd>
          </div>
        ) : null}
      </dl>
    </section>
  );
}
