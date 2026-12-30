/**
 * Hesabım · Yönetici hesabında önceden kalan provider key'leri. Yönetici key
 * kaydedemez ve doğrulayamaz; yalnızca kayıtlı olanları görür ve siler.
 * Kayıtlı key yoksa bölüm hiç gösterilmez.
 */
import { useCallback, useEffect, useRef, useState } from "react";

import { describeKeyFailure } from "@/auth/providerKeyErrors";
import { deleteProviderKey, listProviderKeys, type ProviderKey } from "@/auth/providerKeysApi";
import { ConfirmBox } from "@/components/admin/ConfirmBox";
import { BTN } from "@/components/admin/adminShared";
import { ErrorState } from "@/components/common/ErrorState";
import { describeError } from "@/lib/api";

type State = { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; keys: readonly ProviderKey[] };

export function StoredKeysSection() {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [confirming, setConfirming] = useState<ProviderKey["provider"] | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const noticeRef = useRef<HTMLParagraphElement>(null);
  /** "Vazgeç" brings this key's button back; it takes the focus when it mounts. */
  const refocus = useRef<ProviderKey["provider"] | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    try {
      const { keys } = await listProviderKeys(signal);
      if (!signal?.aborted) setState({ kind: "ready", keys: keys.filter((k) => k.status !== "not_configured") });
    } catch (err) {
      if (!signal?.aborted) setState({ kind: "error", message: describeError(err) });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  useEffect(() => {
    if (notice) noticeRef.current?.focus();
  }, [notice]);

  async function remove(item: ProviderKey) {
    setConfirming(null);
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await deleteProviderKey(item.provider);
      setState((prev) => (prev.kind === "ready" ? { kind: "ready", keys: prev.keys.filter((k) => k.provider !== item.provider) } : prev));
      setNotice(`${item.name} key'i silindi.`);
    } catch (err) {
      const failure = describeKeyFailure(err, "delete", item);
      setError(`${failure.title} ${failure.text}`.trim());
      if (failure.refresh) void load();
    } finally {
      setBusy(false);
    }
  }

  if (state.kind === "loading") return null;
  if (state.kind === "ready" && state.keys.length === 0 && !notice && !error) return null;

  return (
    <section
      aria-labelledby="stored-keys-heading"
      data-testid="account-stored-keys"
      className="space-y-3 rounded-lg border border-surface-border bg-surface-raised p-4"
    >
      <h2 id="stored-keys-heading" className="font-medium text-slate-100">Kayıtlı provider key'leri</h2>
      <p className="text-xs text-slate-400">
        Yönetici hesapları analiz yapmaz; bu key'ler kullanılmaz ve yenisi eklenemez. İsterseniz silebilirsiniz.
      </p>
      {state.kind === "error" ? (
        <ErrorState message={state.message} onRetry={() => void load()} />
      ) : state.keys.length > 0 ? (
        <ul className="divide-y divide-surface-border">
          {state.keys.map((k) => (
            <li key={k.provider} className="py-2.5">
              {confirming === k.provider ? (
                <ConfirmBox
                  question={`${k.name} key'i silinsin mi?`}
                  confirmLabel="Evet, sil"
                  onCancel={() => {
                    refocus.current = k.provider;
                    setConfirming(null);
                  }}
                  onConfirm={() => void remove(k)}
                />
              ) : (
                <div className="flex items-center justify-between gap-3">
                  <p className="min-w-0 text-sm text-slate-200">
                    {k.name}
                    {k.last4 ? <span className="ml-2 font-mono text-xs text-slate-400">•••• {k.last4}</span> : null}
                  </p>
                  <button
                    ref={(el) => {
                      if (!el || refocus.current !== k.provider) return;
                      refocus.current = null;
                      el.focus();
                    }}
                    type="button"
                    disabled={busy}
                    aria-label={`${k.name} key'ini sil`}
                    onClick={() => setConfirming(k.provider)}
                    className={BTN}
                  >
                    Sil
                  </button>
                </div>
              )}
            </li>
          ))}
        </ul>
      ) : null}
      {notice ? <p ref={noticeRef} tabIndex={-1} role="status" className="text-sm text-emerald-300 outline-none">{notice}</p> : null}
      {error ? <p role="alert" className="text-sm text-red-300">{error}</p> : null}
    </section>
  );
}
