/**
 * Explains whether the signed-in user can start an analysis (strict own-key
 * mode) and, when not, how to fix it. Pair it with `useProviderKeyStatus`:
 *
 *   const keyStatus = useProviderKeyStatus();
 *   <ProviderKeyGate status={keyStatus} />
 *   <button disabled={!keyStatus.canAnalyze}
 *           aria-describedby={keyStatus.canAnalyze ? undefined : PROVIDER_KEY_GATE_ID}>
 *
 * The element carrying `id` exists whenever `canAnalyze` is false, so a
 * disabled submit button can point at the reason.
 */
import { Link } from "react-router";

import type { ProviderKeyStatus } from "@/hooks/useProviderKeyStatus";

export const PROVIDER_KEY_GATE_ID = "provider-key-gate";

const API_KEYS_PATH = "/settings/api-keys";

const BLOCKED_CLASSES =
  "rounded-md border border-risk-medium/40 bg-risk-medium/10 px-3 py-2 text-sm text-slate-200";

function ApiKeysLink() {
  return (
    <Link to={API_KEYS_PATH} className="font-medium text-accent underline">
      API Key'lerim sayfasına git
    </Link>
  );
}

interface ProviderKeyGateProps {
  status: ProviderKeyStatus;
  /** Override when more than one gate is on a page. */
  id?: string;
}

export function ProviderKeyGate({ status, id = PROVIDER_KEY_GATE_ID }: ProviderKeyGateProps) {
  const { state } = status;
  switch (state.kind) {
    case "not-applicable":
      return null;
    case "checking":
      return (
        <p id={id} className="text-xs text-slate-400" data-testid="provider-key-gate-checking">
          Provider key durumunuz kontrol ediliyor…
        </p>
      );
    case "ready":
      return (
        <p className="text-xs text-slate-400" data-testid="provider-key-gate-ready">
          Analizler doğrulanmış key'lerinizle yapılır:{" "}
          <span className="text-slate-200">{state.verified.map((k) => k.name).join(", ")}</span>.
          Key'i olmayan veya doğrulanmamış provider'lar atlanır.
        </p>
      );
    case "error":
      return (
        <p className="text-xs text-slate-400" data-testid="provider-key-gate-error">
          Provider key durumunuz alınamadı; analiz isteğiniz sunucuda yine denetlenir.
        </p>
      );
    case "missing":
      return (
        <div id={id} role="status" className={BLOCKED_CLASSES} data-testid="provider-key-gate">
          Analiz için doğrulanmış bir provider API key'i gerekli.{" "}
          {state.unverified > 0
            ? "Kaydettiğiniz key'leri API Key'lerim sayfasında doğrulayın."
            : "API Key'lerim sayfasından key ekleyip doğrulayın."}{" "}
          <ApiKeysLink />
        </div>
      );
    case "account-required":
      return (
        <div id={id} role="status" className={BLOCKED_CLASSES} data-testid="provider-key-gate">
          Analiz için kayıtlı bir hesapla giriş yapıp API key ekleyin. Başlangıç yöneticisi
          provider key saklayamaz.
        </div>
      );
    case "unavailable":
      return (
        <div id={id} role="status" className={BLOCKED_CLASSES} data-testid="provider-key-gate">
          Sunucuda provider key şifreleme yapılandırılmamış; key kaydedilemediği için analiz
          yapılamıyor. Sistem yöneticinize başvurun.
        </div>
      );
  }
}
