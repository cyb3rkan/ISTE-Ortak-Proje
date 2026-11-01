/**
 * "API Key'lerim" — kullanıcının kendi provider API key'leri (`/me/provider-keys`).
 *
 *  - Her rol (Normal Kullanıcı, SOC Ekip Üyesi, Yönetici) kendi key'lerini
 *    yönetir; backend yalnızca oturumdaki hesabın key'lerini döndürür.
 *  - Key girilmeyen provider için analizde sunucu key'i kullanılır (varsa).
 *    Kendi key'iyle yapılan analizler kullanıcıya özel cache'te tutulur.
 *  - SECURITY: Ham key yalnızca bu kartın input state'inde, kaydedilene kadar
 *    yaşar; kayıttan sonra temizlenir. Backend key'i geri döndürmez; ekranda
 *    yalnızca durum ve (uzun key'lerde) son 4 karakter görünür. "Doğrulandı"
 *    yalnızca provider'a yapılan gerçek bir kontrolün sonucudur.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link } from "react-router";

import {
  checkProviderKey,
  deleteProviderKey,
  listProviderKeys,
  saveProviderKey,
  validateProviderKeyInput,
} from "@/auth/providerKeysApi";
import type { ProviderKey, ProviderKeyList, ProviderKeyStatus } from "@/auth/providerKeysApi";
import { useAuth } from "@/auth/useAuth";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { describeError } from "@/lib/api";
import { config } from "@/lib/config";
import { findProvider } from "@/lib/providerCatalog";

type Tone = "ok" | "warn" | "error" | "neutral";

// Açıklamalar dil kuralına göre: anlatım Türkçe, teknik terimler İngilizce.
const PROVIDER_DESCRIPTIONS: Readonly<Record<string, string>> = {
  virustotal: "Hash, URL, domain ve IP için reputation ve engine detection sorguları.",
  abuseipdb: "IP adresleri için abuse report'ları ve abuse confidence score.",
  shodan: "İnternete açık host, port ve servis bilgileri; bilinen CVE'ler.",
  otx: "AlienVault OTX (Open Threat Exchange) threat intelligence pulse'ları.",
  greynoise: "Internet scanner noise'unu hedefli saldırılardan ayırır; RIOT ile bilinen servisler.",
  zerobounce: "Email doğrulama: spamtrap, disposable adres ve domain age tespiti.",
};

const STATUS_BADGE: Readonly<Record<ProviderKeyStatus, { label: string; tone: Tone }>> = {
  not_configured: { label: "Key eklenmemiş", tone: "neutral" },
  saved_unverified: { label: "Kayıtlı · doğrulanmadı", tone: "warn" },
  verified: { label: "Doğrulandı", tone: "ok" },
  invalid: { label: "Invalid key", tone: "error" },
  permission_denied: { label: "Permission denied", tone: "error" },
  rate_limited: { label: "Rate limit", tone: "warn" },
  provider_unreachable: { label: "Provider'a ulaşılamıyor", tone: "warn" },
  unexpected_error: { label: "Beklenmeyen hata", tone: "error" },
};

const STATUS_HELP: Partial<Record<ProviderKeyStatus, string>> = {
  saved_unverified: "Key kaydedildi ama henüz provider'da denenmedi. \"Doğrula\" ile kontrol edebilirsiniz.",
  invalid: "Provider key'i kabul etmedi (HTTP 401). Key'i eksiksiz kopyaladığınızdan emin olup yeniden girin.",
  permission_denied: "Key geçerli ama hesabınızın bu sorgu için API izni yok (HTTP 403).",
  rate_limited: "Provider rate limit veya kota sınırına ulaştı (HTTP 429). Bir süre sonra yeniden deneyin.",
  provider_unreachable: "Provider'a şu anda ulaşılamıyor; sorun key'de olmayabilir. Daha sonra yeniden deneyin.",
  unexpected_error: "Key doğrulanamadı. Key'i yeniden kaydetmeyi deneyin.",
};

const TONE_CLASSES: Readonly<Record<Tone, string>> = {
  ok: "bg-risk-low/15 text-risk-low border-risk-low/40",
  warn: "bg-risk-medium/15 text-risk-medium border-risk-medium/40",
  error: "bg-risk-critical/15 text-risk-critical border-risk-critical/40",
  neutral: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};

function formatDate(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleString("tr-TR");
}

interface KeyCardProps {
  item: ProviderKey;
  canStore: boolean;
  onChange: (updated: ProviderKey, message: string) => void;
}

function KeyCard({ item, canStore, onChange }: KeyCardProps) {
  const info = findProvider(item.provider);
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  // Two-step delete: "Sil" arms a confirmation; Esc / Vazgeç disarm it.
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const deleteRef = useRef<HTMLButtonElement>(null);
  const cancelDeleteRef = useRef<HTMLButtonElement>(null);
  const restoreDeleteFocus = useRef(false);

  useEffect(() => {
    if (confirmingDelete) {
      cancelDeleteRef.current?.focus();
      const onKey = (event: KeyboardEvent) => {
        if (event.key === "Escape") {
          restoreDeleteFocus.current = true;
          setConfirmingDelete(false);
        }
      };
      window.addEventListener("keydown", onKey);
      return () => window.removeEventListener("keydown", onKey);
    }
    if (restoreDeleteFocus.current) {
      restoreDeleteFocus.current = false;
      deleteRef.current?.focus();
    }
    return undefined;
  }, [confirmingDelete]);
  const [error, setError] = useState<string | null>(null);
  const badge = STATUS_BADGE[item.status];
  const hasKey = item.status !== "not_configured";
  const inputId = `provider-key-${item.provider}`;

  async function run(
    action: () => Promise<ProviderKey>,
    message: string | ((result: ProviderKey) => string),
  ) {
    setBusy(true);
    setError(null);
    try {
      const result = await action();
      onChange(result, typeof message === "string" ? message : message(result));
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const problem = validateProviderKeyInput(value);
    if (problem) {
      setError(problem);
      return;
    }
    const key = value;
    await run(async () => {
      const saved = await saveProviderKey(item.provider, key);
      setValue(""); // ham key kayıttan sonra bellekte tutulmaz
      return saved;
    }, `${item.name}: API key kaydedildi.`);
  }

  const updated = formatDate(item.updated_at);
  const checked = formatDate(item.checked_at);

  return (
    <li
      className="rounded-lg border border-surface-border bg-surface-raised p-4"
      data-testid={`provider-key-${item.provider}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="font-medium text-slate-100">{item.name}</h2>
          {PROVIDER_DESCRIPTIONS[item.provider] ? (
            <p className="text-xs text-slate-400">{PROVIDER_DESCRIPTIONS[item.provider]}</p>
          ) : null}
          {info ? <p className="text-xs text-slate-500">IOC type: {info.iocTypes}</p> : null}
          {info ? (
            <p className="mt-1 flex flex-wrap gap-x-3 text-xs" data-testid="provider-key-links">
              <Link to={`/settings/api-keys/guides/${info.id}`} className="text-accent hover:underline">
                Key nasıl alınır?
              </Link>
              <a href={info.docsUrl} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">
                API dokümantasyonu<span className="sr-only"> (yeni sekmede açılır)</span>
              </a>
            </p>
          ) : null}
        </div>
        <span
          data-testid="provider-key-status"
          className={`rounded-md border px-2 py-0.5 text-xs font-medium ${TONE_CLASSES[badge.tone]}`}
        >
          {badge.label}
        </span>
      </div>

      {hasKey ? (
        <p className="mt-2 text-xs text-slate-400">
          Kayıtlı key: <span className="font-mono text-slate-200">{item.last4 ? `••••${item.last4}` : "••••"}</span>
          {updated ? ` · güncellendi: ${updated}` : ""}
          {checked ? ` · son doğrulama: ${checked}` : ""}
        </p>
      ) : null}
      {STATUS_HELP[item.status] ? (
        <p className="mt-1 text-xs text-slate-400">{STATUS_HELP[item.status]}</p>
      ) : null}
      <p className="mt-1 text-xs text-slate-500" data-testid="server-key-note">
        {hasKey
          ? "Analizlerinizde bu provider için kendi key'iniz kullanılır."
          : item.server_key_configured
            ? "Key eklemezseniz bu provider için sunucunun key'i kullanılır."
            : "Sunucuda bu provider için key yok; key eklemezseniz bu provider analizde kullanılmaz."}
      </p>

      <form className="mt-3 flex flex-wrap items-end gap-2" onSubmit={handleSave} noValidate>
        <label htmlFor={inputId} className="flex min-w-0 flex-1 flex-col gap-1 text-xs text-slate-400">
          {hasKey ? "Yeni API key (değiştirmek için)" : "API key"}
          <input
            id={inputId}
            type="password"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            autoComplete="off"
            spellCheck={false}
            maxLength={256}
            disabled={busy || !canStore}
            className="min-h-9 rounded-md border border-surface-border bg-surface px-2 font-mono text-sm text-slate-200 disabled:opacity-50"
          />
        </label>
        <button
          type="submit"
          disabled={busy || !canStore || value.length === 0}
          className="min-h-9 rounded-md bg-accent px-3 text-xs font-medium text-white disabled:opacity-50"
        >
          Kaydet
        </button>
        {hasKey ? (
          <>
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void run(
                  () => checkProviderKey(item.provider),
                  (r) => `${item.name}: doğrulama sonucu — ${STATUS_BADGE[r.status].label}.`,
                )
              }
              className="min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200 disabled:opacity-50"
            >
              Doğrula
            </button>
            {confirmingDelete ? (
              <div
                role="group"
                aria-label={`${item.name} key silme onayı`}
                data-testid="provider-key-delete-confirm"
                className="flex w-full flex-wrap items-center gap-2 rounded-md border border-risk-critical/40 bg-risk-critical/5 px-3 py-2"
              >
                <p className="text-xs text-slate-200">
                  {item.name} key'i silinsin mi? Analizlerde sunucunun key'i kullanılır (varsa).
                </p>
                <div className="ml-auto flex gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setConfirmingDelete(false);
                      void run(() => deleteProviderKey(item.provider), `${item.name}: key silindi.`);
                    }}
                    className="min-h-9 rounded-md bg-risk-critical/80 px-3 text-xs font-medium text-white disabled:opacity-50"
                  >
                    Evet, key'i sil
                  </button>
                  <button
                    ref={cancelDeleteRef}
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      restoreDeleteFocus.current = true;
                      setConfirmingDelete(false);
                    }}
                    className="min-h-9 rounded-md border border-surface-border px-3 text-xs text-slate-200"
                  >
                    Vazgeç
                  </button>
                </div>
              </div>
            ) : (
              <button
                ref={deleteRef}
                type="button"
                disabled={busy}
                onClick={() => setConfirmingDelete(true)}
                className="min-h-9 rounded-md border border-risk-critical/40 px-3 text-xs text-risk-critical disabled:opacity-50"
              >
                Sil
              </button>
            )}
          </>
        ) : null}
      </form>
      {error ? (
        <p role="alert" className="mt-2 text-xs text-red-300">
          {error}
        </p>
      ) : null}
    </li>
  );
}

type State =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: ProviderKeyList };

export function ApiKeysPage() {
  const { status, user } = useAuth();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [notice, setNotice] = useState<string | null>(null);

  const signedIn = config.authMode === "jwt" && status === "authenticated" && !!user;
  // Env tabanlı başlangıç yöneticisinin kayıtlı hesabı (ve e-postası) yoktur.
  const storedAccount = signedIn && user?.email !== undefined;

  const load = useCallback(async (signal?: AbortSignal) => {
    setState({ kind: "loading" });
    try {
      const data = await listProviderKeys(signal);
      if (!signal?.aborted) setState({ kind: "ready", data });
    } catch (err) {
      if (!signal?.aborted) setState({ kind: "error", message: describeError(err) });
    }
  }, []);

  useEffect(() => {
    if (!storedAccount) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [storedAccount, load]);

  function handleChange(updated: ProviderKey, message: string) {
    setState((prev) =>
      prev.kind === "ready"
        ? {
            kind: "ready",
            data: {
              ...prev.data,
              keys: prev.data.keys.map((k) => (k.provider === updated.provider ? updated : k)),
            },
          }
        : prev,
    );
    setNotice(message);
  }

  const header = (
    <div>
      <h1 className="text-xl font-bold text-slate-100">API Key'lerim</h1>
      <p className="mt-1 text-sm text-slate-400">
        Provider'lar için kendi API key'lerinizi girin. Key girmediğiniz provider'larda sunucunun
        key'i kullanılır. Kendi key'inizle yapılan analizler yalnızca sizin cache'inizde tutulur.
      </p>
    </div>
  );

  if (!signedIn || !storedAccount) {
    return (
      <div className="space-y-4">
        {header}
        <EmptyState
          title={signedIn ? "Başlangıç yöneticisi sunucu key'lerini kullanır." : "Bu sayfa için oturum açmanız gerekir."}
          description={
            signedIn
              ? "Kendi provider key'lerinizi kayıtlı bir hesapla yönetebilirsiniz."
              : "API key'lerinizi yönetmek için giriş yapın."
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {header}
      <p aria-live="polite" className="text-sm text-emerald-300" data-testid="api-keys-notice">
        {notice ?? ""}
      </p>
      {state.kind === "loading" ? <LoadingState label="API key'ler yükleniyor…" /> : null}
      {state.kind === "error" ? <ErrorState message={state.message} onRetry={() => void load()} /> : null}
      {state.kind === "ready" ? (
        <>
          {!state.data.encryption_configured ? (
            <p
              role="status"
              data-testid="encryption-not-configured"
              className="rounded-md border border-risk-medium/40 bg-risk-medium/10 px-3 py-2 text-xs text-risk-medium"
            >
              Sunucuda key şifreleme yapılandırılmamış; şu anda key kaydedilemez. Analizler sunucu
              key'leriyle çalışmaya devam eder. Sistem yöneticinize başvurun.
            </p>
          ) : null}
          <ul className="space-y-3">
            {state.data.keys.map((item) => (
              <KeyCard
                key={item.provider}
                item={item}
                canStore={state.data.encryption_configured}
                onChange={handleChange}
              />
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}
