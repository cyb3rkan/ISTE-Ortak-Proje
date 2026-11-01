/**
 * İki aşamalı doğrulama (TOTP) — `/settings/mfa`.
 *
 *  - Kurulum: sunucu yeni bir secret üretir; secret (4'lü gruplar) ve
 *    `otpauth://` URI'si gösterilir, uygulamadaki kodla etkinleştirilir.
 *    QR üretilmez (ek bağımlılık yok); kimlik doğrulayıcı uygulamalar secret'ı
 *    elle veya URI'den kabul eder.
 *  - Kurtarma kodları yalnızca etkinleştirmede, bir kez gösterilir.
 *  - Kapatma parola + kod (veya kurtarma kodu) ister.
 *  - Başlangıç (env) yöneticisinin secret'ı sunucu ortamındadır; burada kurulamaz.
 *
 * SECURITY: secret ve kurtarma kodları yalnızca bileşen state'inde tutulur,
 * hiçbir yere yazılmaz ve sayfadan çıkınca kaybolur. Tüm kontroller backend'de.
 */

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";

import type { MfaSetup, MfaStatus } from "@/auth/authTypes";
import { activateMfa, disableMfa, getMfaStatus, setupMfa } from "@/auth/mfaApi";
import { useAuth } from "@/auth/useAuth";
import { Card } from "@/components/common/Card";
import { CopyButton } from "@/components/common/CopyButton";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { describeError } from "@/lib/api";

const CODE_RE = /^[0-9]{6}$/;
const INPUT =
  "mt-1 w-full rounded-md border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 focus:border-accent focus:outline-hidden";
const PRIMARY =
  "min-h-9 rounded-md bg-accent px-4 text-sm font-semibold text-slate-900 hover:bg-accent/90 disabled:opacity-50";

function grouped(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

function Alert({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p role="alert" className="rounded-md border border-risk-critical/40 bg-risk-critical/10 px-3 py-2 text-xs text-risk-critical">
      {message}
    </p>
  );
}

function SetupFlow({ onDone }: { onDone: (codes: string[]) => void }) {
  const [setup, setSetup] = useState<MfaSetup | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function start(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!password) {
      setError("Kuruluma başlamak için mevcut parolanızı girin.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setSetup(await setupMfa(password));
    } catch (err) {
      setError(describeError(err));
    } finally {
      setPassword("");
      setBusy(false);
    }
  }

  async function activate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!CODE_RE.test(code)) {
      setError("Uygulamadaki 6 haneli kodu girin.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      onDone(await activateMfa(code));
    } catch (err) {
      setError(describeError(err));
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  if (!setup) {
    return (
      <form className="space-y-3" onSubmit={(e) => void start(e)} noValidate>
        <p className="text-sm text-slate-300">
          Girişte parolanıza ek olarak kimlik doğrulayıcı uygulamanızdaki (ör. Google
          Authenticator, Aegis, 1Password) 6 haneli kod istenir.
        </p>
        <div>
          <label htmlFor="mfa-setup-password" className="text-xs font-medium text-slate-400">
            Mevcut parola
          </label>
          <input
            id="mfa-setup-password"
            data-testid="mfa-setup-password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={`${INPUT} max-w-72`}
          />
        </div>
        <Alert message={error} />
        <button type="submit" disabled={busy} className={PRIMARY} data-testid="mfa-start">
          {busy ? "Hazırlanıyor…" : "Kurulumu başlat"}
        </button>
      </form>
    );
  }

  return (
    <form className="space-y-4" onSubmit={(e) => void activate(e)} noValidate>
      <ol className="list-decimal space-y-3 pl-5 text-sm text-slate-300">
        <li>
          Uygulamanıza bu anahtarı ekleyin (elle girin veya bağlantıyı açın):
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <code data-testid="mfa-secret" className="break-all rounded-sm bg-surface px-2 py-1 font-mono text-sm text-slate-100">
              {grouped(setup.secret)}
            </code>
            <CopyButton value={setup.secret} label="Anahtarı kopyala" />
          </div>
          <p className="mt-2 text-xs text-slate-400">
            Kurulum bağlantısı:{" "}
            <span data-testid="mfa-uri" className="break-all font-mono">{setup.otpauth_uri}</span>
          </p>
        </li>
        <li>
          <label htmlFor="mfa-activate-code">Uygulamanın gösterdiği 6 haneli kodu girin:</label>
          <input
            id="mfa-activate-code"
            data-testid="mfa-activate-code"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            onChange={(e) => setCode(e.target.value.trim())}
            className={`${INPUT} max-w-40 font-mono tracking-widest`}
          />
        </li>
      </ol>
      <Alert message={error} />
      <button type="submit" disabled={busy} className={PRIMARY} data-testid="mfa-activate">
        {busy ? "Doğrulanıyor…" : "Etkinleştir"}
      </button>
    </form>
  );
}

function RecoveryCodes({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  return (
    <div className="space-y-3" data-testid="mfa-recovery-codes">
      <p className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-sm text-amber-200">
        İki aşamalı doğrulama etkin. Bu kurtarma kodlarını güvenli bir yere kaydedin:
        telefonunuza erişemezseniz her biri bir kez girişte kullanılabilir. Kodlar bir daha
        gösterilmez. Yönetici iseniz yönetim sayfaları için çıkış yapıp yeniden giriş yapın.
      </p>
      <ul className="grid grid-cols-2 gap-2 font-mono text-sm text-slate-100 sm:grid-cols-5">
        {codes.map((c) => (
          <li key={c} className="rounded-sm bg-surface px-2 py-1 text-center">{c}</li>
        ))}
      </ul>
      <div className="flex gap-2">
        <CopyButton value={codes.join("\n")} label="Kodları kopyala" />
        <button type="button" onClick={onClose} className={PRIMARY}>
          Kaydettim
        </button>
      </div>
    </div>
  );
}

function DisableForm({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!password || (!useRecovery && !CODE_RE.test(code)) || (useRecovery && !code)) {
      setError("Parolanızı ve geçerli bir kodu girin.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await disableMfa(password, useRecovery ? { recovery_code: code } : { code });
      onDone();
    } catch (err) {
      setError(describeError(err));
    } finally {
      setPassword("");
      setCode("");
      setBusy(false);
    }
  }

  return (
    <form className="space-y-3" onSubmit={(e) => void submit(e)} noValidate>
      <p className="text-sm text-slate-300">
        Kapatmak için parolanızı ve uygulamadaki güncel kodu girin. Yönetici hesaplarında
        iki aşamalı doğrulama zorunluysa kapattıktan sonra yönetim sayfalarına erişemezsiniz.
      </p>
      <div>
        <label htmlFor="mfa-disable-password" className="text-xs font-medium text-slate-400">Parola</label>
        <input
          id="mfa-disable-password"
          data-testid="mfa-disable-password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className={INPUT}
        />
      </div>
      <div>
        <label htmlFor="mfa-disable-code" className="text-xs font-medium text-slate-400">
          {useRecovery ? "Kurtarma kodu" : "6 haneli kod"}
        </label>
        <input
          id="mfa-disable-code"
          data-testid="mfa-disable-code"
          inputMode={useRecovery ? "text" : "numeric"}
          autoComplete="one-time-code"
          value={code}
          onChange={(e) => setCode(e.target.value.trim())}
          className={`${INPUT} max-w-48 font-mono`}
        />
        <button
          type="button"
          onClick={() => { setUseRecovery((v) => !v); setCode(""); }}
          className="mt-1 text-xs text-accent hover:underline"
        >
          {useRecovery ? "Uygulama kodu kullan" : "Kurtarma kodu kullan"}
        </button>
      </div>
      <Alert message={error} />
      <button
        type="submit"
        disabled={busy}
        data-testid="mfa-disable"
        className="min-h-9 rounded-md border border-red-500/40 px-4 text-sm text-red-300 hover:bg-red-500/10 disabled:opacity-50"
      >
        {busy ? "Kapatılıyor…" : "İki aşamalı doğrulamayı kapat"}
      </button>
    </form>
  );
}

export function MfaSettingsPage() {
  const { user } = useAuth();
  const bootstrap = !!user && user.email === undefined;
  const [status, setStatus] = useState<MfaStatus | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoadError(null);
    try {
      const next = await getMfaStatus(signal);
      if (!signal?.aborted) setStatus(next);
    } catch (err) {
      if (!signal?.aborted) setLoadError(describeError(err));
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  let body;
  if (bootstrap) {
    body = (
      <p className="text-sm text-slate-300">
        Başlangıç yöneticisi veritabanında kayıtlı bir hesap değildir; ikinci adımı sunucu
        ortamındaki <code className="font-mono">IOC_WEB_BOOTSTRAP_ADMIN_TOTP_SECRET</code> ile
        yapılandırılır (<code className="font-mono">python -m ioc_enricher.web.api.security.totp</code>{" "}
        bir secret üretir).{" "}
        {status ? (status.enabled ? "Şu an etkin." : "Şu an yapılandırılmamış.") : null}
      </p>
    );
  } else if (codes) {
    body = <RecoveryCodes codes={codes} onClose={() => { setCodes(null); void load(); }} />;
  } else if (loadError) {
    body = <ErrorState message={loadError} onRetry={() => void load()} />;
  } else if (!status) {
    body = <LoadingState label="Durum yükleniyor…" />;
  } else if (status.enabled) {
    body = (
      <div className="space-y-4">
        <p data-testid="mfa-status" className="text-sm text-emerald-300">
          İki aşamalı doğrulama etkin · {status.recovery_codes_left} kurtarma kodu kaldı.
        </p>
        <DisableForm onDone={() => void load()} />
      </div>
    );
  } else {
    body = <SetupFlow onDone={setCodes} />;
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold text-slate-100">İki Aşamalı Doğrulama</h1>
        <p className="mt-1 text-sm text-slate-400">
          Hesabınızı yalnızca parolayla değil, telefonunuzdaki kimlik doğrulayıcı uygulamayla da
          koruyun. Yönetici hesapları için zorunlu olabilir.
        </p>
      </div>
      <Card title="Kimlik doğrulayıcı uygulama">{body}</Card>
    </div>
  );
}
