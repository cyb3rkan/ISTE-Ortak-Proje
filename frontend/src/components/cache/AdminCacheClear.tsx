/**
 * "Clear the whole cache", shown to the system administrator only; the server
 * enforces the level again (DELETE /cache, confirm=true).
 * A typed confirmation guards against an accidental click.
 */
import { useId, useState } from "react";

import { describeAdminError } from "@/auth/adminUsersApi";
import { clearCache } from "@/lib/api";
import { formatNumber } from "@/lib/format";

const WORD = "TEMİZLE";

export function AdminCacheClear({ entries, onCleared }: { entries: number; onCleared: () => void }) {
  const titleId = useId();
  const inputId = useId();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const confirmed = typed.trim().toLocaleUpperCase("tr-TR") === WORD;

  async function handleClear() {
    if (!confirmed) return;
    setBusy(true);
    setResult(null);
    try {
      const res = await clearCache();
      setResult(
        res.cleared
          ? { ok: true, text: `Cache temizlendi: ${formatNumber(res.removed_entries)} kayıt silindi.` }
          : { ok: false, text: "Cache temizlenemedi." },
      );
      setTyped("");
      if (res.cleared) onCleared();
    } catch (err) {
      setResult({ ok: false, text: describeAdminError(err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby={titleId} className="glass border-red-400/35">
      <header className="flex items-center gap-2 px-4 py-3">
        <h2 id={titleId} className="text-sm font-semibold text-red-300">Sistem Yöneticisi · tehlikeli işlem</h2>
        <span className="ml-auto text-xs text-slate-400">yalnızca Sistem Yöneticisi görür</span>
      </header>
      <div className="divider-fade" aria-hidden="true" />
      <div className="flex flex-wrap items-end gap-4 p-4">
        <div className="min-w-[16rem] flex-1">
          <p className="font-semibold text-slate-100">Tüm cache'i temizle</p>
          <p className="mt-1 text-xs text-slate-400">
            {formatNumber(entries)} kayıt silinir; sonraki analizler provider'ları yeniden sorgular ve kota harcar.
            Geri alınamaz.
          </p>
        </div>
        <label htmlFor={inputId} className="flex flex-col gap-1 text-xs text-slate-400">
          Onay için {WORD} yaz
          <input
            id={inputId}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            autoComplete="off"
            spellCheck={false}
            disabled={busy}
            className="min-h-10 w-60 rounded-xl border border-red-400/35 bg-surface px-3 font-mono text-sm text-slate-100 outline-hidden focus:border-red-300/70"
          />
        </label>
        <button
          type="button"
          disabled={!confirmed || busy}
          onClick={() => void handleClear()}
          className="min-h-10 rounded-xl bg-red-600/85 px-4 text-sm font-semibold text-white transition hover:bg-red-600 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Cache'i temizle
        </button>
      </div>
      {result ? (
        <p role={result.ok ? "status" : "alert"} className={`px-4 pb-4 text-sm ${result.ok ? "text-green-300" : "text-red-300"}`}>
          {result.text}
        </p>
      ) : null}
    </section>
  );
}
