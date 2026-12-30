/**
 * Sistem Yöneticisinin ana sayfası: GET /admin/system özeti, Yönetici eksikliği
 * uyarısı, yeni kayıtları açma / kapatma ve önbellek temizleme.
 */
import { useCallback, useEffect, useState, type ReactNode } from "react";

import { getSystemStatus, setRegistrationEnabled } from "@/auth/adminSystemApi";
import { describeAdminError } from "@/auth/adminUsersApi";
import type { RegistrationSetting, SystemStatus } from "@/auth/authTypes";
import { isMfaRequired } from "@/auth/mfaApi";
import { AdminCacheClear } from "@/components/cache/AdminCacheClear";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { forgetCachedEntries } from "@/lib/analysisLog";
import { formatBytes, formatNumber } from "@/lib/format";

import { ManagerCoverage } from "./ManagerCoverage";
import { ConfirmedAction } from "./ConfirmedAction";
import { MfaRequiredNotice, Pill } from "./adminShared";

type State =
  | { kind: "loading" }
  | { kind: "mfa-required" }
  | { kind: "error"; message: string }
  | { kind: "ready"; status: SystemStatus };

/** "1 gün 2 saat", "3 saat 5 dk", "4 dk". */
export function uptimeText(seconds: number): string {
  const minutes = Math.floor(seconds / 60);
  const days = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);
  if (days > 0) return `${days} gün ${hours} saat`;
  return hours > 0 ? `${hours} saat ${minutes % 60} dk` : `${minutes} dk`;
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="glass rounded-2xl p-4">
      <dt className="text-xs text-slate-400">{label}</dt>
      <dd className="mt-1 text-slate-100">{children}</dd>
    </div>
  );
}

function Summary({ status }: { status: SystemStatus }) {
  const count = (role: string) => formatNumber(status.accounts_by_role[role] ?? 0);
  const stateful = (on: boolean, yes: string, no: string) => <Pill tone={on ? "ok" : "warn"}>{on ? yes : no}</Pill>;
  return (
    <section aria-labelledby="system-heading" data-testid="system-summary">
      <h2 id="system-heading" className="sr-only">Sistem özeti</h2>
      <dl className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Fact label="Sürüm">{status.version}</Fact>
        <Fact label="Çalışma süresi">{uptimeText(status.uptime_seconds)}</Fact>
        <Fact label="Hesap veritabanı">
          {formatBytes(status.database_size_bytes)}
          {status.schema_version !== null ? (
            <span className="block text-xs text-slate-400">Şema sürümü {status.schema_version}</span>
          ) : null}
        </Fact>
        <Fact label="Kayıtlı hesaplar">
          {count("user")} normal · {count("analyst")} SOC · {count("admin")} yönetici
        </Fact>
        <Fact label="E-posta gönderimi">{stateful(status.email_delivery === "configured", "Ayarlı", "Ayarlanmamış")}</Fact>
        <Fact label="Yönetici MFA zorunluluğu">{stateful(status.admin_mfa_required, "Açık", "Kapalı")}</Fact>
        <Fact label="Yapay zekâ analizi">
          <Pill tone={status.ai_enabled ? "ok" : "neutral"}>{status.ai_enabled ? "Açık" : "Kapalı"}</Pill>
        </Fact>
        <Fact label="Önbellek">
          {formatNumber(status.cache.entries)} kayıt
          <span className="block text-xs text-slate-400">{formatBytes(status.cache.size_bytes)}</span>
        </Fact>
      </dl>
      <div className="glass mt-3 rounded-2xl p-4">
        <h3 className="text-xs text-slate-400">Sunucudaki provider anahtarları</h3>
        <ul className="mt-2 flex flex-wrap gap-2">
          {status.providers.map((p) => (
            <li key={p.name}>
              <Pill tone={p.configured ? "ok" : "neutral"}>{`${p.name}: ${p.configured ? "var" : "yok"}`}</Pill>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

interface RegistrationProps {
  setting: RegistrationSetting;
  onChanged: (setting: RegistrationSetting) => void;
}

function RegistrationCard({ setting, onChanged }: RegistrationProps) {
  const { enabled, locked_by_server: locked } = setting;
  return (
    <section aria-labelledby="registration-heading" data-testid="system-registration" className="glass rounded-2xl p-5">
      <div className="mb-3 flex items-center gap-2">
        <h2 id="registration-heading" className="font-semibold text-slate-100">Yeni kayıtlar</h2>
        <Pill tone={enabled ? "ok" : "off"}>{enabled ? "Açık" : "Kapalı"}</Pill>
      </div>
      <ConfirmedAction
        title={enabled ? "Kayıt sayfası herkese açık" : "Kayıt sayfası kapalı"}
        description={
          enabled
            ? "Kapatırsanız yeni hesap açılamaz; mevcut hesaplar ve bekleyen doğrulamalar etkilenmez."
            : "Açarsanız ziyaretçiler yeniden hesap oluşturabilir."
        }
        unavailable={
          locked ? "Yeni kayıtlar sunucu ayarlarında kapalı; panelden açılamaz. Sunucu ayarını değiştirmek gerekir." : null
        }
        buttonLabel={enabled ? "Yeni kayıtları kapat" : "Yeni kayıtları aç"}
        question={enabled ? "Yeni kayıtlar kapatılsın mı?" : "Yeni kayıtlar herkese açılsın mı?"}
        confirmLabel={enabled ? "Evet, kapat" : "Evet, aç"}
        run={async () => {
          const next = await setRegistrationEnabled(!enabled);
          onChanged(next);
          return { text: next.enabled ? "Yeni kayıtlar açıldı." : "Yeni kayıtlar kapatıldı." };
        }}
      />
    </section>
  );
}

export function SystemTab({ username }: { username: string }) {
  const [state, setState] = useState<State>({ kind: "loading" });

  // A reload keeps the page on screen, so the result of the action stays readable.
  const load = useCallback(async (signal?: AbortSignal) => {
    setState((prev) => (prev.kind === "ready" ? prev : { kind: "loading" }));
    try {
      const status = await getSystemStatus(signal);
      if (!signal?.aborted) setState({ kind: "ready", status });
    } catch (err) {
      if (signal?.aborted) return;
      setState(isMfaRequired(err) ? { kind: "mfa-required" } : { kind: "error", message: describeAdminError(err) });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  if (state.kind === "loading") return <LoadingState label="Sistem özeti yükleniyor…" />;
  if (state.kind === "mfa-required") return <MfaRequiredNotice />;
  if (state.kind === "error") return <ErrorState message={state.message} onRetry={() => void load()} />;

  const { status } = state;
  return (
    <div className="space-y-4">
      <ManagerCoverage mfaRequired={status.admin_mfa_required} />
      <Summary status={status} />
      <RegistrationCard
        setting={status.registration}
        onChanged={(registration) =>
          setState((prev) => (prev.kind === "ready" ? { kind: "ready", status: { ...prev.status, registration } } : prev))
        }
      />
      <AdminCacheClear
        entries={status.cache.entries}
        onCleared={() => {
          forgetCachedEntries(username);
          void load();
        }}
      />
    </div>
  );
}
