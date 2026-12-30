/**
 * The signed-in user's provider usage. Read on mount and when the page says
 * something was spent (`reload`); there is no polling. A failed read keeps the
 * last numbers and never breaks the page.
 *
 * Answers can arrive out of order (a slow quota read, then a deleted key):
 * a provider's value is only replaced by a request that started later.
 */
import { useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

import { adminLevel } from "@/auth/adminLevel";
import { onNewAccessToken } from "@/auth/tokenStore";
import { getProviderUsage, refreshProviderUsage } from "@/auth/usageApi";
import type { ProviderUsage, RefreshableProvider } from "@/auth/usageApi";
import { AuthContext } from "@/auth/useAuth";
import { ApiError } from "@/lib/api";
import { config } from "@/lib/config";

export interface RefreshState {
  busy: boolean;
  /** Epoch ms before which the server would not ask the provider again. */
  nextAt: number | null;
  error: string | null;
}

export interface ProviderUsageState {
  /** Null while unknown (loading, unreadable, no stored account). */
  usage: readonly ProviderUsage[] | null;
  failed: boolean;
  refreshes: ReadonlyMap<string, RefreshState>;
  reload: () => void;
  /** Ask the server to read the real quota; `background` when nobody clicked. */
  refresh: (provider: RefreshableProvider, background: boolean) => void;
}

function describeRefreshError(err: unknown): string {
  const code = err instanceof ApiError ? err.problem?.type?.split("/").pop() : undefined;
  if (code === "provider-key-invalid") return "Provider bu key'i geçersiz sayıyor; kullanım okunamadı.";
  if (code === "provider-key-not-configured") return "Bu provider için kayıtlı key yok.";
  if (code === "provider-unreachable") return "Provider'a ulaşılamadı; kullanım güncellenemedi.";
  return "Kullanım güncellenemedi; daha sonra yeniden deneyin.";
}

export function useProviderUsage(): ProviderUsageState {
  const auth = useContext(AuthContext);
  const user = auth?.status === "authenticated" ? auth.user : null;
  // Administrators do not analyse; the bootstrap one has no stored account.
  const owner =
    config.authMode === "jwt" && user && adminLevel(user) === null && user.email !== undefined ? user.username : null;

  const [byProvider, setByProvider] = useState<ReadonlyMap<string, ProviderUsage> | null>(null);
  const [failed, setFailed] = useState(false);
  const [refreshes, setRefreshes] = useState<ReadonlyMap<string, RefreshState>>(new Map());
  // One object per account: an answer for another account is dropped.
  const session = useRef<{ applied: Map<string, number>; running: Set<string>; expired: boolean } | null>(null);
  const turn = useRef(0);

  const reload = useCallback(() => {
    const mine = session.current;
    if (!mine) return;
    const started = ++turn.current;
    void (async () => {
      try {
        const list = await getProviderUsage();
        if (session.current !== mine) return;
        const newer = list.filter((u) => started > (mine.applied.get(u.provider) ?? 0));
        for (const u of newer) mine.applied.set(u.provider, started);
        setByProvider((prev) => new Map([...(prev ?? []), ...newer.map((u) => [u.provider, u] as const)]));
        mine.expired = false;
        setFailed(false);
      } catch (err: unknown) {
        if (session.current !== mine) return;
        mine.expired = err instanceof ApiError && err.status === 401;
        setFailed(true);
      }
    })();
  }, []);

  const refresh = useCallback(
    (provider: RefreshableProvider, background: boolean) => {
      const mine = session.current;
      if (!mine || mine.running.has(provider)) return;
      mine.running.add(provider);
      const started = ++turn.current;
      const note = (state: RefreshState) => setRefreshes((prev) => new Map(prev).set(provider, state));
      note({ busy: true, nextAt: null, error: null });
      void (async () => {
        try {
          const answer = await refreshProviderUsage(provider, background);
          if (session.current !== mine) return;
          const next = answer.next_refresh_at ? Date.parse(answer.next_refresh_at) : Number.NaN;
          note({ busy: false, nextAt: Number.isNaN(next) ? null : next, error: null });
          if (started > (mine.applied.get(provider) ?? 0)) {
            mine.applied.set(provider, started);
            setByProvider((prev) => new Map(prev ?? []).set(provider, answer.usage));
          } else {
            reload(); // something newer was shown meanwhile; read it once more
          }
        } catch (err: unknown) {
          if (session.current === mine) note({ busy: false, nextAt: null, error: describeRefreshError(err) });
        } finally {
          mine.running.delete(provider);
        }
      })();
    },
    [reload],
  );

  useEffect(() => {
    setByProvider(null);
    setFailed(false);
    setRefreshes(new Map());
    if (owner === null) return;
    const mine = { applied: new Map<string, number>(), running: new Set<string>(), expired: false };
    session.current = mine;
    reload();
    const stop = onNewAccessToken(() => {
      if (mine.expired) reload();
    });
    return () => {
      session.current = null;
      stop();
    };
  }, [owner, reload]);

  return useMemo(
    () => ({ usage: byProvider ? [...byProvider.values()] : null, failed, refreshes, reload, refresh }),
    [byProvider, failed, refreshes, reload, refresh],
  );
}
