/**
 * Hesap silme onayı: kullanıcı adı aynen yazılmadan "Kalıcı olarak sil"
 * açılmaz. Esc'yi açan panel yönetir (önce bu pencereyi kapatır).
 */
import { useEffect, useId, useRef, useState } from "react";

import { BTN } from "./adminShared";

interface Props {
  username: string;
  busy: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function DeleteAccountDialog({ username, busy, onConfirm, onCancel }: Props) {
  const titleId = useId();
  const inputId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [typed, setTyped] = useState("");
  const matches = typed === username;

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/60 p-4">
      <div role="dialog" aria-modal="true" aria-labelledby={titleId} className="glass-strong w-full max-w-sm p-5">
        <h2 id={titleId} className="font-semibold text-slate-100">
          {username} hesabı silinsin mi?
        </h2>
        <p className="mt-2 text-sm text-slate-300">
          Hesap, kayıtlı API anahtarları ve iki aşamalı doğrulama bilgileri kalıcı olarak silinir;
          oturumları sona erer. Kullanıcı adı 24 saat boyunca yeniden alınamaz. Bu işlem geri alınamaz.
        </p>
        <form
          className="mt-4 space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (matches && !busy) onConfirm();
          }}
        >
          <label htmlFor={inputId} className="block text-xs text-slate-400">
            Onay için kullanıcı adını yazın: <span className="font-mono text-slate-200">{username}</span>
          </label>
          <input
            id={inputId}
            ref={inputRef}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            autoComplete="off"
            spellCheck={false}
            className="min-h-9 w-full rounded-md border border-red-500/35 bg-surface px-2 font-mono text-sm text-slate-100"
          />
          <div className="flex justify-end gap-2">
            <button type="button" onClick={onCancel} className={BTN}>
              Vazgeç
            </button>
            <button
              type="submit"
              disabled={!matches || busy}
              className="min-h-9 rounded-lg bg-red-600 px-3 text-sm font-medium text-white disabled:cursor-not-allowed disabled:opacity-50"
            >
              Kalıcı olarak sil
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
