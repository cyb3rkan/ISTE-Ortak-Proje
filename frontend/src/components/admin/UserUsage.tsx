/** Yönetici · bir hesabın provider istek sayıları ve bugünkü yorumları. IOC ve key içermez. */
import { useCallback, useEffect, useState } from "react";

import { describeAdminError } from "@/auth/adminUsersApi";
import { getUserUsage } from "@/auth/usageApi";
import type { UserUsage as Usage } from "@/auth/usageApi";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { findProvider } from "@/lib/providerCatalog";
import { count } from "@/lib/usage";

type State = { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; usage: Usage };

export function UserUsage({ userId }: { userId: number }) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const load = useCallback(
    async (signal?: AbortSignal) => {
      setState({ kind: "loading" });
      try {
        const usage = await getUserUsage(userId, signal);
        if (!signal?.aborted) setState({ kind: "ready", usage });
      } catch (err: unknown) {
        if (!signal?.aborted) setState({ kind: "error", message: describeAdminError(err) });
      }
    },
    [userId],
  );
  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  if (state.kind === "loading") return <LoadingState label="Kullanım yükleniyor…" />;
  if (state.kind === "error") return <ErrorState message={state.message} onRetry={() => void load()} />;
  const { usage } = state;
  return (
    <div data-testid="admin-user-usage" className="space-y-2 text-sm">
      <table className="w-full tabular-nums">
        <thead className="text-xs text-slate-400">
          <tr>
            <th scope="col" className="py-1 text-left font-medium">Provider</th>
            <th scope="col" className="py-1 text-right font-medium">Bugün</th>
            <th scope="col" className="py-1 pl-3 text-right font-medium">Bu ay</th>
          </tr>
        </thead>
        <tbody>
          {usage.providers.map((p) => (
            <tr key={p.provider} className="border-t border-surface-border/60">
              <th scope="row" lang="en" className="py-1 text-left font-normal text-slate-300">
                {findProvider(p.provider)?.name ?? p.provider}
              </th>
              <td className="py-1 text-right text-slate-100">{count(p.requests_today)}</td>
              <td className="py-1 pl-3 text-right text-slate-100">{count(p.requests_this_month)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="text-slate-300">
        Bugünkü yapay zekâ yorumu: <b className="font-semibold text-slate-100">{count(usage.ai_comments_today)}</b>
      </p>
    </div>
  );
}
