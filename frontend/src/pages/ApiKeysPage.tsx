/**
 * "API Key'lerim" — kullanıcının kendi provider API key'leri (`/me/provider-keys`).
 *
 *  - Her rol (Normal Kullanıcı, SOC Ekip Üyesi, Yönetici) kendi key'lerini
 *    yönetir; backend yalnızca oturumdaki hesabın key'lerini döndürür.
 *  - Sıkı mod: analizler yalnızca kullanıcının doğrulanmış key'leriyle yapılır;
 *    key'i olmayan veya doğrulanmamış provider atlanır, sunucu key'i yedek
 *    değildir. Analizler kullanıcıya özel cache'te tutulur.
 *  - Kaydetme key'i önce provider'da dener; yalnızca kabul edilen key saklanır,
 *    diğer sonuçlarda eski key olduğu gibi kalır (ayrıca /check çağrılmaz).
 *  - SECURITY: Ham key yalnızca seçili provider'ın input state'inde yaşar;
 *    kaydedilince, reddedilince ve başka provider seçilince atılır. Geçici
 *    hatada tekrar denenebilsin diye alanda kalır. Backend
 *    key'i geri döndürmez; ekranda yalnızca durum ve (uzun key'lerde) son 4
 *    karakter görünür. "Doğrulandı" yalnızca provider'a yapılan gerçek bir
 *    kontrolün sonucudur.
 *  - Düzen (varyant 1): solda özet + durum gruplu liste, sağda seçili provider.
 */

import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Link, useLocation } from "react-router";

import { describeKeyFailure } from "@/auth/providerKeyErrors";
import type { KeyAction } from "@/auth/providerKeyErrors";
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
import { UsagePanel } from "@/components/usage/UsagePanel";
import { useProviderUsage } from "@/hooks/useProviderUsage";
import { REFRESHABLE } from "@/auth/usageApi";
import type { RefreshableProvider } from "@/auth/usageApi";
import { KeyAccess, KeyPageLink } from "@/components/providers/ProviderKeyLinks";
import { ProviderLogo } from "@/components/providers/ProviderLogo";
import { describeError } from "@/lib/api";
import { config } from "@/lib/config";
import { findProvider } from "@/lib/providerCatalog";
import { PROVIDER_GUIDES } from "@/lib/providerGuides";
import { PROVIDER_WEIGHTS } from "@/lib/providerWeights";

type Tone = "ok" | "warn" | "error" | "neutral";

// Açıklamalar dil kuralına göre: anlatım Türkçe, teknik terimler İngilizce.
const PROVIDER_DESCRIPTIONS: Readonly<Record<string, string>> = {
  virustotal: "Hash, URL, domain ve IP için reputation ve engine detection sorguları.",
  abuseipdb: "IP adresleri için abuse report'ları ve abuse confidence score.",
  shodan: "İnternete açık host, port ve servis bilgileri; bilinen CVE'ler.",
  otx: "AlienVault OTX (Open Threat Exchange) threat intelligence pulse'ları.",
  crowdsec: "IP itibarı, görülen saldırı davranışları ve arka plan gürültüsü; bilinen zararsız servisler.",
  zerobounce: "Email doğrulama: spamtrap, disposable adres ve domain age tespiti.",
};

const STATUS_BADGE: Readonly<Record<ProviderKeyStatus, { label: string; tone: Tone }>> = {
  not_configured: { label: "Key eklenmemiş", tone: "neutral" },
  saved_unverified: { label: "Kayıtlı · doğrulanmadı", tone: "warn" },
  verified: { label: "Doğrulandı", tone: "ok" },
  invalid: { label: "Geçersiz key", tone: "error" },
  permission_denied: { label: "Yetki yetersiz", tone: "error" },
  rate_limited: { label: "Limit dolu", tone: "warn" },
  provider_unreachable: { label: "Provider'a ulaşılamıyor", tone: "warn" },
  unexpected_error: { label: "Beklenmeyen hata", tone: "error" },
};

const STATUS_HELP: Partial<Record<ProviderKeyStatus, string>> = {
  saved_unverified: "Key kaydedildi ama henüz provider'da denenmedi. \"Doğrula\" ile kontrol edebilirsiniz.",
  invalid: "Provider key'i kabul etmedi (HTTP 401). Key'i eksiksiz kopyaladığınızdan emin olup yeniden girin.",
  permission_denied: "Key geçerli ama hesabınızın bu sorgu için API izni yok (HTTP 403).",
  rate_limited: "Provider rate limit veya kota sınırına ulaştı (HTTP 429). Bir süre sonra yeniden deneyin.",
  provider_unreachable: "Provider'a şu anda ulaşılamıyor; sorun key'de olmayabilir. Daha sonra yeniden deneyin.",
  unexpected_error: "Key doğrulanamadı; sorun key'de olmayabilir. Biraz sonra \"Doğrula\" ile yeniden deneyin.",
};

/** CrowdSec and OTX refuse an invalid key with 403; CrowdSec's 429 means the monthly quota. */
const PROVIDER_STATUS_HELP: Partial<Record<ProviderKey["provider"], Partial<Record<ProviderKeyStatus, string>>>> = {
  crowdsec: {
    invalid: "CrowdSec key'i kabul etmedi (HTTP 403). Key'i eksiksiz kopyaladığınızdan emin olup yeniden girin.",
    rate_limited:
      "CrowdSec aylık kotası dolmuş olabilir (HTTP 429). Kota yenilendikten sonra “Doğrula” ile yeniden deneyin.",
  },
  otx: {
    invalid: "AlienVault OTX key'i kabul etmedi (HTTP 403). Key'i eksiksiz kopyaladığınızdan emin olup yeniden girin.",
  },
};

function badgeOf(item: ProviderKey): { label: string; tone: Tone } {
  return item.provider === "crowdsec" && item.status === "rate_limited"
    ? { label: "Kota dolmuş olabilir", tone: "warn" }
    : STATUS_BADGE[item.status];
}

function statusHelp(item: ProviderKey): string | undefined {
  return PROVIDER_STATUS_HELP[item.provider]?.[item.status] ?? STATUS_HELP[item.status];
}

const TONE_CLASSES: Readonly<Record<Tone, string>> = {
  ok: "bg-risk-low/15 text-risk-low border-risk-low/40",
  warn: "bg-risk-medium/15 text-risk-medium border-risk-medium/40",
  error: "bg-risk-critical/15 text-risk-critical border-risk-critical/40",
  neutral: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};

type Group = "attention" | "active" | "addable";

const GROUPS: ReadonlyArray<{ id: Group; title: string; color: string }> = [
  { id: "attention", title: "İlgi bekliyor", color: "text-yellow-300" },
  { id: "active", title: "Aktif", color: "text-green-300" },
  { id: "addable", title: "Eklenebilir — kapsamını artır", color: "text-slate-300" },
];

function groupOf(status: ProviderKeyStatus): Group {
  if (status === "verified") return "active";
  if (status === "not_configured") return "addable";
  return "attention";
}

function weightOf(provider: string): number {
  const info = findProvider(provider);
  return info ? PROVIDER_WEIGHTS[info.id] : 0;
}

/** First provider that needs attention, else the first addable one, else the first. */
function defaultSelection(keys: readonly ProviderKey[]): string | null {
  return (
    keys.find((k) => groupOf(k.status) === "attention")?.provider ??
    keys.find((k) => groupOf(k.status) === "addable")?.provider ??
    keys[0]?.provider ??
    null
  );
}

function formatDate(iso: string | null): string | null {
  if (!iso) return null;
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleString("tr-TR");
}

const START_HERE = "Buradan başla";

interface KeyNavProps {
  keys: readonly ProviderKey[];
  selected: string | null;
  onSelect: (provider: string) => void;
}

/** Left panel: summary and the providers grouped by what they need. */
function KeyNav({ keys, selected, onSelect }: KeyNavProps) {
  const verified = keys.filter((k) => k.status === "verified");
  const attention = keys.filter((k) => groupOf(k.status) === "attention").length;
  const weight = verified.reduce((sum, k) => sum + weightOf(k.provider), 0);

  return (
    <nav aria-label="Provider key'leri" className="glass self-start p-2">
      <div data-testid="api-keys-summary" className="px-3 pb-2 pt-3">
        <p className="text-2xl font-bold text-slate-50">
          {verified.length}
          <span className="text-sm font-medium text-slate-400"> / {keys.length} key doğrulandı</span>
        </p>
        <div className="my-2 h-1.5 overflow-hidden rounded-full bg-white/10" aria-hidden="true">
          <div className="h-full rounded-full bg-[linear-gradient(90deg,#818cf8,#22d3ee)]" style={{ width: `${weight}%` }} />
        </div>
        <p className="text-xs text-slate-400">
          Skorun en fazla <b className="text-slate-100">{weight}/100</b> puanı
          {attention > 0 ? (
            <>
              {" · "}
              <b className="text-yellow-300">{attention} key ilgi bekliyor</b>
            </>
          ) : null}
        </p>
      </div>

      {GROUPS.map((group) => {
        const items = keys.filter((k) => groupOf(k.status) === group.id);
        if (items.length === 0) return null;
        return (
          <div key={group.id} data-testid="api-keys-group" className="mt-2">
            <h2 className={`px-3 pb-1 pt-2 text-[10.5px] font-bold uppercase tracking-wider ${group.color}`}>
              {group.title} · {items.length}
            </h2>
            <ul className="space-y-0.5">
              {items.map((item) => {
                const active = item.provider === selected;
                const badge = badgeOf(item);
                const info = findProvider(item.provider);
                const startHere = item.status === "not_configured" && !!info && !!PROVIDER_GUIDES[info.id].startHere;
                return (
                  <li key={item.provider}>
                    <button
                      type="button"
                      aria-pressed={active}
                      aria-controls={`provider-${item.provider}`}
                      aria-label={`${item.name} — ${badge.label}${startHere ? ` — ${START_HERE}` : ""}`}
                      onClick={() => onSelect(item.provider)}
                      className={`flex min-h-11 w-full items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-sm transition ${
                        active
                          ? "bg-[linear-gradient(90deg,rgb(99_102_241/0.22),transparent)] shadow-[inset_2px_0_0_#818cf8]"
                          : "hover:bg-white/[0.04]"
                      }`}
                    >
                      <ProviderLogo id={info?.id ?? null} name={item.name} size={30} />
                      <span className="min-w-0 flex-1">
                        <span lang="en" className="block truncate text-slate-100">{item.name}</span>
                        <span className="block font-mono text-[11px] text-slate-400">
                          {item.last4 ? `••••${item.last4}` : `+${weightOf(item.provider)} puan`}
                        </span>
                        {startHere ? (
                          <span className="mt-0.5 inline-block rounded-full bg-indigo-500/25 px-2 py-0.5 text-[10.5px] font-semibold text-indigo-100">
                            {START_HERE}
                          </span>
                        ) : null}
                      </span>
                      <span className={`shrink-0 rounded-full border px-2 py-0.5 text-[10.5px] font-semibold ${TONE_CLASSES[badge.tone]}`}>
                        {badge.label}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        );
      })}
    </nav>
  );
}

interface Notice {
  text: string;
  failed: boolean;
}

interface KeyCardProps {
  item: ProviderKey;
  canStore: boolean;
  /** The request running for this provider, also after leaving and reopening its card. */
  pending: KeyAction | null;
  /** Claims the provider for one request; false when one is already running. */
  onStart: (action: KeyAction) => boolean;
  onEnd: () => void;
  onChange: (updated: ProviderKey) => void;
  onNotice: (notice: Notice | null) => void;
  /** Re-reads the list without closing the card; false when it cannot be read. */
  onRefresh: () => Promise<boolean>;
}

/** Right panel: the selected provider (key form, status, what it checks). */
function KeyCard({ item, canStore, pending, onStart, onEnd, onChange, onNotice, onRefresh }: KeyCardProps) {
  const info = findProvider(item.provider);
  const titleId = useId();
  const formatId = useId();
  const [value, setValue] = useState("");
  const busy = pending !== null;
  const [savedMessage, setSavedMessage] = useState<string | null>(null);
  const cardRef = useRef<HTMLElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const submitRef = useRef<HTMLButtonElement>(null);
  const hintId = useId();
  const quotaId = useId();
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
  const [error, setError] = useState<{ title: string; text: string } | null>(null);
  const badge = badgeOf(item);
  const guide = info ? PROVIDER_GUIDES[info.id] : undefined;
  const hasKey = item.status !== "not_configured";
  const quotaNote = hasKey && guide?.quotaStaysVisible ? guide.quota : undefined;
  const inputId = `provider-key-${item.provider}`;
  const formatProblem = value ? validateProviderKeyInput(value) : null;

  /**
   * One request at a time per provider. The result goes into the card, or to
   * the page notice when another provider was opened meanwhile.
   */
  async function run(action: KeyAction, request: () => Promise<ProviderKey>, onDone: (result: ProviderKey) => void) {
    if (!onStart(action)) return;
    const wasVerified = item.status === "verified";
    setError(null);
    setSavedMessage(null);
    onNotice(null);
    try {
      const result = await request();
      onChange(result);
      onDone(result);
    } catch (err) {
      const failure = describeKeyFailure(err, action, item);
      const notes = [failure.text];
      if (failure.refresh) {
        notes.push(
          (await onRefresh())
            ? "Liste yenilendi; güncel durumu kontrol edin."
            : "Güncel durumu görmek için sayfayı yenileyin.",
        );
      }
      if (action === "save" && wasVerified && failure.storedKeyUntouched) {
        notes.push("Eski key'iniz kullanılmaya devam ediyor.");
      }
      if (action === "check" && failure.storedKeyUntouched) notes.push("Kayıtlı key'in durumu değişmedi.");
      const text = notes.join(" ");
      if (!cardRef.current) {
        onNotice({ text: [`${item.name}:`, failure.title, text].filter(Boolean).join(" "), failed: true });
        return;
      }
      setError({ title: failure.title, text });
      if (action === "save" && !failure.keepInput) {
        setValue("");
        leaveSubmit(inputRef.current);
      }
    } finally {
      onEnd();
    }
  }

  /** The submit button turns off once the field is empty; do not drop the focus with it. */
  function leaveSubmit(target: HTMLElement | null) {
    if (document.activeElement === submitRef.current) target?.focus({ preventScroll: true });
  }

  function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const problem = validateProviderKeyInput(value);
    if (problem) {
      setSavedMessage(null);
      setError({ title: "", text: problem });
      return;
    }
    void run("save", () => saveProviderKey(item.provider, value), () => {
      const message = `${item.name} key'i doğrulandı ve kaydedildi. Artık analizlerinizde bu key kullanılıyor.`;
      if (!cardRef.current) {
        onNotice({ text: message, failed: false });
        return;
      }
      setValue(""); // ham key kayıttan sonra bellekte tutulmaz
      setSavedMessage(message);
      leaveSubmit(cardRef.current);
    });
  }

  const updated = formatDate(item.updated_at);
  const checked = formatDate(item.checked_at);
  const steps = [
    { label: "1 · Key'i al", state: value ? "done" : "now" },
    { label: "2 · Yapıştır", state: value ? "done" : "todo" },
    { label: "3 · Kaydet ve doğrula", state: value && !formatProblem ? "now" : "todo" },
  ] as const;

  return (
    <section
      ref={cardRef}
      // Target of "/settings/api-keys#provider-<id>" links (Provider'lar page).
      id={`provider-${item.provider}`}
      tabIndex={-1}
      aria-labelledby={titleId}
      className="glass scroll-mt-4 p-5 outline-none focus:shadow-[0_0_0_4px_rgb(99_102_241/0.22)]"
      data-testid={`provider-key-${item.provider}`}
    >
      <div className="flex flex-wrap items-start gap-4">
        <ProviderLogo id={info?.id ?? null} name={item.name} size={54} />
        <div className="min-w-0 flex-1">
          <h2 id={titleId} lang="en" className="text-xl font-semibold text-slate-50">{item.name}</h2>
          {PROVIDER_DESCRIPTIONS[item.provider] ? (
            <p className="text-sm text-slate-400">{PROVIDER_DESCRIPTIONS[item.provider]}</p>
          ) : null}
          {info ? (
            <p className="mt-0.5 text-xs text-slate-400">
              IOC type: {info.iocTypes} · skora en fazla{" "}
              <b className="text-slate-100">+{PROVIDER_WEIGHTS[info.id]} puan</b>
            </p>
          ) : null}
          {info ? (
            <p className="mt-1 flex flex-wrap gap-x-3 text-xs" data-testid="provider-key-links">
              <Link to={`/settings/api-keys/guides/${info.id}`} className="text-indigo-300 hover:underline">
                Key nasıl alınır?
              </Link>
              <a href={info.docsUrl} target="_blank" rel="noopener noreferrer" className="text-indigo-300 hover:underline">
                API dokümantasyonu<span className="sr-only"> (yeni sekmede açılır)</span>
              </a>
            </p>
          ) : null}
        </div>
        <span
          data-testid="provider-key-status"
          className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${TONE_CLASSES[badge.tone]}`}
        >
          {badge.label}
        </span>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-[minmax(0,1fr)_240px]">
        <div className="min-w-0">
          {!hasKey ? (
            <ol className="mb-3 flex flex-wrap gap-1.5" aria-label="Key ekleme adımları">
              {steps.map((step) => (
                <li
                  key={step.label}
                  data-state={step.state}
                  aria-current={step.state === "now" ? "step" : undefined}
                  className={`rounded-full border px-2.5 py-0.5 text-[11.5px] ${
                    step.state === "done"
                      ? "border-green-400/35 text-green-300"
                      : step.state === "now"
                        ? "border-indigo-400/50 bg-indigo-500/[0.12] text-indigo-100"
                        : "border-slate-400/25 text-slate-400"
                  }`}
                >
                  {step.label}
                </li>
              ))}
            </ol>
          ) : null}

          {!hasKey && guide ? <KeyAccess guide={guide} /> : null}

          {hasKey ? (
            <p className="text-xs text-slate-400">
              Kayıtlı key: <span className="font-mono text-slate-200">{item.last4 ? `••••${item.last4}` : "••••"}</span>
              {updated ? ` · güncellendi: ${updated}` : ""}
              {checked ? ` · son doğrulama: ${checked}` : ""}
              {guide ? <>{" · "}<KeyPageLink guide={guide} /></> : null}
            </p>
          ) : null}
          {statusHelp(item) ? (
            <p
              data-testid="key-issue"
              className="mt-2 rounded-xl border border-yellow-400/25 bg-yellow-400/[0.06] px-3 py-2 text-xs leading-relaxed text-yellow-100"
            >
              {statusHelp(item)}
            </p>
          ) : null}
          <p className="mt-2 text-xs text-slate-400" data-testid="server-key-note">
            {item.status === "verified"
              ? "Analizlerinizde bu provider için kendi key'iniz kullanılır."
              : hasKey
                ? "Bu key doğrulanana kadar analizde kullanılmaz."
                : "Key eklemezseniz bu provider analizlerinizde kullanılmaz."}
          </p>

          <form className="mt-4 flex flex-wrap items-end gap-2" onSubmit={handleSave} noValidate>
            <label htmlFor={inputId} className="flex min-w-0 flex-1 basis-64 flex-col gap-1 text-xs text-slate-400">
              {hasKey ? "Yeni API key (değiştirmek için)" : "API key"}
              <input
                ref={inputRef}
                id={inputId}
                type="password"
                value={value}
                onChange={(e) => setValue(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                maxLength={256}
                readOnly={busy}
                disabled={!canStore}
                aria-describedby={value ? formatId : undefined}
                className="min-h-10 rounded-xl border border-surface-border bg-surface px-3 font-mono text-sm text-slate-200 outline-hidden focus:border-indigo-400/60 disabled:opacity-50"
              />
            </label>
            <button
              ref={submitRef}
              type="submit"
              // Not `disabled` while it runs: the keyboard focus stays here.
              aria-disabled={busy || undefined}
              aria-describedby={pending === "save" ? hintId : undefined}
              disabled={!canStore || (!busy && value.length === 0)}
              className="min-h-10 rounded-xl px-4 text-xs font-semibold disabled:opacity-50 aria-disabled:cursor-progress aria-disabled:opacity-70 bg-[linear-gradient(135deg,#6366f1,#4f46e5)] text-white shadow-[0_6px_20px_rgb(79_70_229/0.3)] hover:brightness-110 transition"
            >
              {pending === "save" ? "Doğrulanıyor…" : "Kaydet ve doğrula"}
            </button>
            {/* Always present, so screen readers announce what appears in it. */}
            <p
              id={hintId}
              role="status"
              className={
                pending === "save" || pending === "check"
                  ? "flex min-h-10 select-none items-center text-xs text-slate-300"
                  : savedMessage
                    ? "order-last w-full rounded-xl border border-green-400/30 bg-green-400/[0.08] px-3 py-2 text-xs leading-relaxed text-green-200"
                    : "sr-only"
              }
            >
              {pending === "save" || pending === "check" ? (
                <>
                  <span className="sr-only">{item.name} key'i doğrulanıyor. </span>
                  En fazla 15 saniye sürer
                </>
              ) : (
                savedMessage
              )}
            </p>
            {hasKey ? (
              <>
                <button
                  type="button"
                  disabled={busy}
                  aria-describedby={quotaNote ? quotaId : undefined}
                  onClick={() =>
                    void run("check", () => checkProviderKey(item.provider), (r) =>
                      onNotice({ text: `${item.name}: doğrulama sonucu — ${badgeOf(r).label}.`, failed: false }),
                    )
                  }
                  className="min-h-10 rounded-xl border border-surface-border px-3 text-xs text-slate-200 disabled:opacity-50"
                >
                  Doğrula
                </button>
                {confirmingDelete ? (
                  <div
                    role="group"
                    aria-label={`${item.name} key silme onayı`}
                    data-testid="provider-key-delete-confirm"
                    className="flex w-full flex-wrap items-center gap-2 rounded-xl border border-risk-critical/40 bg-risk-critical/5 px-3 py-2"
                  >
                    <p className="text-xs text-slate-200">
                      {item.name} key'i silinsin mi? Bu provider artık analizlerinizde kullanılmaz.
                    </p>
                    <div className="ml-auto flex gap-2">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => {
                          setConfirmingDelete(false);
                          void run("delete", () => deleteProviderKey(item.provider), () =>
                            onNotice({ text: `${item.name}: key silindi.`, failed: false }),
                          );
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
                    className="min-h-10 rounded-xl border border-risk-critical/40 px-3 text-xs text-risk-critical disabled:opacity-50"
                  >
                    Sil
                  </button>
                )}
              </>
            ) : null}
          </form>
          {quotaNote ? (
            <p id={quotaId} data-testid="key-quota" className="mt-1.5 text-[11.5px] text-slate-400">
              {quotaNote}
            </p>
          ) : null}
          {value ? (
            // Live format check only — whether the key works is the provider's answer.
            <p
              id={formatId}
              data-testid="key-format"
              className={`mt-1.5 text-[11.5px] ${formatProblem ? "text-yellow-300" : "text-green-300"}`}
            >
              {formatProblem ?? `✓ Biçim uygun (${value.length} karakter) — geçerli olup olmadığını ${item.name} söyleyecek.`}
            </p>
          ) : null}
          {error ? (
            <p
              role="alert"
              className="mt-3 rounded-xl border border-risk-critical/40 bg-risk-critical/10 px-3 py-2 text-xs leading-relaxed text-red-200"
            >
              {error.title ? <strong className="font-semibold">{error.title} </strong> : null}
              {error.text}
            </p>
          ) : null}
        </div>

        <aside className="grid content-start gap-4 border-surface-border/60 lg:border-l lg:pl-5">
          {info ? (
            <div>
              <p className="mb-1 text-[10.5px] font-bold uppercase tracking-wider text-indigo-300">Kontrol eder</p>
              <ul className="list-disc space-y-0.5 pl-4 text-[12.5px] text-slate-300">
                {info.checks.map((check) => (
                  <li key={check}>{check}</li>
                ))}
              </ul>
            </div>
          ) : null}
          <div data-testid="api-keys-security">
            <p className="mb-1 text-[10.5px] font-bold uppercase tracking-wider text-indigo-300">Güvenlik</p>
            <ul className="space-y-1 text-xs text-slate-300">
              <li>Key'lerin şifreli (AES-GCM) saklanır.</li>
              <li>Ekranda yalnızca son 4 hanesi görünür.</li>
              <li>Her key tek hesaba bağlıdır; yönetici dahil kimse göremez.</li>
            </ul>
          </div>
        </aside>
      </div>
    </section>
  );
}

type State =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; data: ProviderKeyList };

export function ApiKeysPage() {
  const { status, user } = useAuth();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [notice, setNotice] = useState<Notice | null>(null);
  // Requests by provider. The ref decides (a double click comes before the next
  // render), the state draws.
  const running = useRef(new Map<string, KeyAction>());
  const [pending, setPending] = useState<ReadonlyMap<string, KeyAction>>(new Map());
  const [selected, setSelected] = useState<string | null>(null);

  const signedIn = config.authMode === "jwt" && status === "authenticated" && !!user;
  // Sistem Yöneticisinin (env tabanlı) kayıtlı hesabı (ve e-postası) yoktur.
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

  // Which provider is open: "#provider-<id>" from the Provider'lar page wins,
  // otherwise the first one that needs attention. Chosen once per load/link,
  // so saving a key does not jump to another provider.
  const { hash } = useLocation();
  const keys = state.kind === "ready" ? state.data.keys : null;
  const hashProvider = /^#provider-[a-z]+$/.test(hash) ? hash.slice("#provider-".length) : null;
  const focusPending = useRef<string | null>(null);
  // Runs when the list arrives or the link changes — not on every key update.
  const keysLoaded = keys !== null;
  useEffect(() => {
    if (!keys) return;
    if (hashProvider && keys.some((k) => k.provider === hashProvider)) {
      setSelected(hashProvider);
      focusPending.current = hashProvider;
      return;
    }
    setSelected((current) => (current && keys.some((k) => k.provider === current) ? current : defaultSelection(keys)));
  }, [keysLoaded, hashProvider]);

  // Bring the linked provider into view and focus it once it is rendered.
  useEffect(() => {
    if (!selected || focusPending.current !== selected) return;
    focusPending.current = null;
    const target = document.getElementById(`provider-${selected}`);
    target?.scrollIntoView({ block: "start", behavior: "smooth" });
    target?.focus({ preventScroll: true });
  }, [selected]);

  // The real quota of VirusTotal and ZeroBounce is read once per visit (the ref
  // survives StrictMode's second effect run), and again for a newly saved key.
  const usageState = useProviderUsage();
  const { usage, refresh: refreshUsage, reload: reloadUsage } = usageState;
  const readOnOpen = useRef(false);
  useEffect(() => {
    if (!usage || readOnOpen.current) return;
    readOnOpen.current = true;
    for (const provider of REFRESHABLE) {
      if (usage.some((u) => u.provider === provider && u.key_configured)) refreshUsage(provider, true);
    }
  }, [usage, refreshUsage]);

  /** A key was saved, checked or deleted (or the attempt failed): the counts may have moved. */
  function usageMayHaveChanged(action: KeyAction | undefined, provider: string) {
    reloadUsage();
    const readable = REFRESHABLE.find((p): p is RefreshableProvider => p === provider);
    if (action === "save" && readable) refreshUsage(readable, true);
  }

  function choose(provider: string) {
    setSelected(provider);
    // Phones: the detail sits under the list — move to it.
    if (typeof window.matchMedia === "function" && window.matchMedia("(max-width: 1023px)").matches) {
      focusPending.current = provider;
    }
  }

  function start(provider: string, action: KeyAction): boolean {
    if (running.current.has(provider)) return false;
    running.current.set(provider, action);
    setPending(new Map(running.current));
    return true;
  }

  function end(provider: string) {
    usageMayHaveChanged(running.current.get(provider), provider);
    running.current.delete(provider);
    setPending(new Map(running.current));
  }

  /** Unlike `load`, keeps the cards (and a typed key) on screen. */
  async function refresh(): Promise<boolean> {
    try {
      const data = await listProviderKeys();
      setState({ kind: "ready", data });
      return true;
    } catch {
      return false;
    }
  }

  function handleChange(updated: ProviderKey) {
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
  }

  const header = (
    <div>
      <h1 className="text-2xl font-semibold tracking-tight text-slate-50">API Key'lerim</h1>
      <p className="mt-1 max-w-3xl text-sm text-slate-400">
        Provider'lar için kendi API key'lerinizi girin; key kaydedilmeden önce provider'da denenir. Analizler yalnızca doğrulanmış
        key'lerinizle yapılır; key'i olmayan veya doğrulanmamış provider'lar atlanır. Analizleriniz
        yalnızca sizin cache'inizde tutulur.
      </p>
    </div>
  );

  if (!signedIn || !storedAccount) {
    return (
      <div className="space-y-4">
        {header}
        <EmptyState
          title={signedIn ? "Sistem Yöneticisi provider key saklayamaz." : "Bu sayfa için oturum açmanız gerekir."}
          description={
            signedIn
              ? "Analiz için kayıtlı bir hesapla giriş yapıp API key ekleyin."
              : "API key'lerinizi yönetmek için giriş yapın."
          }
        />
      </div>
    );
  }

  const current = keys?.find((k) => k.provider === selected) ?? null;

  return (
    <div className="space-y-4">
      {header}
      <p
        aria-live="polite"
        className={`text-sm ${notice?.failed ? "text-red-300" : "text-emerald-300"}`}
        data-testid="api-keys-notice"
      >
        {notice?.text ?? ""}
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
              Sunucuda key şifreleme yapılandırılmamış; key kaydedilemediği için analiz yapılamaz.
              Sistem yöneticinize başvurun.
            </p>
          ) : null}
          <div className="grid gap-4 lg:grid-cols-[320px_minmax(0,1fr)]">
            <KeyNav keys={state.data.keys} selected={selected} onSelect={choose} />
            {current ? (
              // key=provider: switching providers drops any unsaved key that was typed.
              <KeyCard
                key={current.provider}
                item={current}
                canStore={state.data.encryption_configured}
                pending={pending.get(current.provider) ?? null}
                onStart={(action) => start(current.provider, action)}
                onEnd={() => end(current.provider)}
                onChange={handleChange}
                onNotice={setNotice}
                onRefresh={refresh}
              />
            ) : null}
          </div>
          <UsagePanel state={usageState} />
        </>
      ) : null}
    </div>
  );
}
