/**
 * Sistem Yöneticisi · yapay zekâ yorumu: key ve anahtarın durumu, son çağrı,
 * bugünkü kullanım, açma / kapama ve günlük limitler. Kendi isteğiyle yüklenir;
 * okunamazsa sayfanın geri kalanı etkilenmez. Key'in hiçbir parçası gelmez.
 */
import { useCallback, useEffect, useId, useState, type FormEvent, type ReactNode } from "react";

import { describeAdminError } from "@/auth/adminUsersApi";
import { getAiAdminStatus, updateAiSettings } from "@/auth/aiApi";
import type { AiAdminStatus } from "@/auth/aiApi";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { formatNumber } from "@/lib/format";
import { resetText } from "@/lib/resetTime";

import { ConfirmedAction } from "./ConfirmedAction";
import { BTN_PRIMARY, Pill, formatDateTime, type PillTone } from "./adminShared";

export const USER_DAILY_MAX = 100;
export const SERVER_DAILY_MAX = 1000;

const CALLS: Readonly<Record<string, { label: string; tone: PillTone }>> = {
  ok: { label: "Başarılı", tone: "ok" },
  rate_limited: { label: "Servisin limiti doluydu", tone: "warn" },
  key_rejected: { label: "Key reddedildi", tone: "danger" },
  unreachable: { label: "Servise ulaşılamadı", tone: "warn" },
  bad_answer: { label: "Yanıt kullanılamadı", tone: "warn" },
};

/** Why these limits cannot be saved; null when they can. The server checks the same. */
export function limitProblem(user: string, server: string): string | null {
  const whole = (text: string, max: number) => /^\d{1,4}$/.test(text.trim()) && Number(text) >= 1 && Number(text) <= max;
  if (!whole(user, USER_DAILY_MAX)) return `Kullanıcı limiti 1 ile ${USER_DAILY_MAX} arasında bir tam sayı olmalı.`;
  if (!whole(server, SERVER_DAILY_MAX)) return `Sunucu limiti 1 ile ${SERVER_DAILY_MAX} arasında bir tam sayı olmalı.`;
  return Number(user) > Number(server) ? "Kullanıcı limiti sunucu limitini aşamaz." : null;
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-slate-400">{label}</dt>
      <dd className="mt-1 text-sm text-slate-100">{children}</dd>
    </div>
  );
}

function Limits({ status, onChanged }: { status: AiAdminStatus; onChanged: (next: AiAdminStatus) => void }) {
  const id = useId();
  const [user, setUser] = useState(String(status.limits.user_daily));
  const [server, setServer] = useState(String(status.limits.server_daily));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const unchanged = Number(user) === status.limits.user_daily && Number(server) === status.limits.server_daily;

  async function save(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setNotice("");
    const problem = limitProblem(user, server);
    setError(problem);
    if (problem) return;
    setBusy(true);
    try {
      const next = await updateAiSettings({ user_daily_limit: Number(user), server_daily_limit: Number(server) });
      onChanged(next);
      setUser(String(next.limits.user_daily));
      setServer(String(next.limits.server_daily));
      setNotice("Günlük limitler kaydedildi.");
    } catch (err) {
      setError(describeAdminError(err));
    } finally {
      setBusy(false);
    }
  }

  const field = (key: string, label: string, max: number, value: string, change: (v: string) => void) => (
    <div className="min-w-36 flex-1">
      <label htmlFor={`${id}-${key}`} className="mb-1 block text-xs text-slate-300">{label}</label>
      <input
        id={`${id}-${key}`}
        type="number"
        inputMode="numeric"
        min={1}
        max={max}
        step={1}
        value={value}
        onChange={(e) => {
          change(e.target.value);
          setError(null);
          setNotice("");
        }}
        aria-describedby={error ? `${id}-error` : undefined}
        aria-invalid={error ? true : undefined}
        className="min-h-10 w-full rounded-lg border border-surface-border bg-surface px-3 text-sm tabular-nums text-slate-100"
      />
    </div>
  );

  return (
    <form onSubmit={(e) => void save(e)} noValidate aria-label="Günlük yorum limitleri" className="space-y-2">
      <div className="flex flex-wrap items-end gap-3">
        {field("user", `Kullanıcı başına günlük yorum (1–${USER_DAILY_MAX})`, USER_DAILY_MAX, user, setUser)}
        {field("server", `Sunucu geneli günlük yorum (1–${SERVER_DAILY_MAX})`, SERVER_DAILY_MAX, server, setServer)}
        <button type="submit" disabled={busy || unchanged} className={`${BTN_PRIMARY} min-h-10`}>
          {busy ? "Kaydediliyor…" : "Limitleri kaydet"}
        </button>
      </div>
      {error ? <p id={`${id}-error`} role="alert" className="text-sm text-red-300">{error}</p> : null}
      <p role="status" className={notice ? "text-sm text-emerald-300" : "sr-only"}>{notice}</p>
    </form>
  );
}

type State = { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; status: AiAdminStatus };

export function AiSettingsCard() {
  const [state, setState] = useState<State>({ kind: "loading" });

  const load = useCallback(async (signal?: AbortSignal) => {
    setState({ kind: "loading" });
    try {
      const status = await getAiAdminStatus(signal);
      if (!signal?.aborted) setState({ kind: "ready", status });
    } catch (err) {
      if (!signal?.aborted) setState({ kind: "error", message: describeAdminError(err) });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const status = state.kind === "ready" ? state.status : null;
  const last = status?.last_call ?? null;
  const call = last ? (CALLS[last.result] ?? { label: last.result, tone: "neutral" as const }) : null;
  const rejected = status !== null && status.key_configured && last?.result === "key_rejected";
  const onChanged = (next: AiAdminStatus) => setState({ kind: "ready", status: next });

  return (
    <section aria-labelledby="ai-heading" data-testid="system-ai" className="glass space-y-4 rounded-2xl p-5">
      <div className="flex flex-wrap items-center gap-2">
        <h2 id="ai-heading" className="font-semibold text-slate-100">Yapay zekâ yorumu</h2>
        {status ? (
          <>
            <Pill tone={status.enabled ? "ok" : "off"}>{status.enabled ? "Açık" : "Kapalı"}</Pill>
            <Pill tone={status.key_configured ? "ok" : "warn"}>{status.key_configured ? "Key var" : "Key yok"}</Pill>
          </>
        ) : null}
      </div>
      {state.kind === "loading" ? <LoadingState label="Yapay zekâ durumu yükleniyor…" /> : null}
      {state.kind === "error" ? <ErrorState message={state.message} onRetry={() => void load()} /> : null}
      {status ? (
        <>
          {rejected ? (
            <p
              role="alert"
              data-testid="ai-key-rejected"
              className="rounded-xl border border-red-500/45 bg-red-500/10 px-4 py-3 text-sm text-red-100"
            >
              <b className="font-semibold">Yapay zekâ servisi key'i reddetti.</b> Key geçersiz veya yetkisiz; sunucu
              ayarındaki key değiştirilene kadar yorum üretilemez. Uyarı, başarılı bir çağrıdan sonra kalkar.
            </p>
          ) : null}
          {!status.key_configured ? (
            <p className="text-sm text-amber-200">Sunucuda yapay zekâ key'i tanımlı değil; yorum üretilemez.</p>
          ) : status.enabled && !status.available ? (
            <p className="text-sm text-amber-200">
              Buradaki anahtar açık, ama yapay zekâ sunucu ayarında kapalı; yorum üretilemez.
            </p>
          ) : null}
          <dl className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Fact label="Son çağrı">
              {last && call ? (
                <>
                  <Pill tone={call.tone}>{call.label}</Pill>
                  <span className="mt-1 block text-xs text-slate-400">{formatDateTime(last.at)}</span>
                </>
              ) : (
                "Henüz çağrı yok"
              )}
            </Fact>
            <Fact label="Bugünkü yorumlar">
              {formatNumber(status.today.comments)} / {formatNumber(status.limits.server_daily)}
              <span className="mt-1 block text-xs text-slate-400">Yenilenme: {resetText(status.resets_at) ?? "—"}</span>
            </Fact>
            <Fact label="Bugünkü token">
              {formatNumber(status.today.total_tokens)}
              <span className="mt-1 block text-xs text-slate-400">
                {formatNumber(status.today.prompt_tokens)} giriş · {formatNumber(status.today.completion_tokens)} çıkış
              </span>
            </Fact>
            <Fact label="Model"><span className="wrap-anywhere">{status.model || "—"}</span></Fact>
          </dl>
          <ConfirmedAction
            title={status.enabled ? "Kullanıcılar yorum isteyebilir" : "Yorum isteme kapalı"}
            description={
              status.enabled
                ? "Kapatırsanız yeni yorum üretilmez; kayıtlı yorumlar okunabilir."
                : "Açarsanız kullanıcılar günlük hakları kadar yorum isteyebilir."
            }
            buttonLabel={status.enabled ? "Yapay zekâyı kapat" : "Yapay zekâyı aç"}
            question={status.enabled ? "Yapay zekâ yorumu kapatılsın mı?" : "Yapay zekâ yorumu açılsın mı?"}
            confirmLabel={status.enabled ? "Evet, kapat" : "Evet, aç"}
            run={async () => {
              const next = await updateAiSettings({ enabled: !status.enabled });
              onChanged(next);
              return { text: next.enabled ? "Yapay zekâ yorumu açıldı." : "Yapay zekâ yorumu kapatıldı." };
            }}
          />
          <Limits status={status} onChanged={onChanged} />
        </>
      ) : null}
    </section>
  );
}
