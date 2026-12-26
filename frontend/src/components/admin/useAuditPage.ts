import { useCallback, useEffect, useState } from "react";

import { listAudit } from "@/auth/adminUsersApi";
import type { AuditPage, AuditQuery } from "@/auth/authTypes";
import { isMfaRequired } from "@/auth/mfaApi";
import { describeError } from "@/lib/api";

export type AuditPageState =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; page: AuditPage };

/**
 * Loads one page of GET /admin/audit for `query` (null = do not request) and
 * reloads whenever the query changes. Stale responses are dropped.
 */
export function useAuditPage(query: AuditQuery | null): { state: AuditPageState; reload: () => void } {
  const key = query ? JSON.stringify(query) : null;
  const [state, setState] = useState<AuditPageState>({ kind: query ? "loading" : "idle" });
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (key === null) {
      setState({ kind: "idle" });
      return;
    }
    const q = JSON.parse(key) as AuditQuery;
    const controller = new AbortController();
    setState({ kind: "loading" });
    listAudit(q, controller.signal).then(
      (page) => {
        if (!controller.signal.aborted) setState({ kind: "ready", page });
      },
      (err: unknown) => {
        if (controller.signal.aborted) return;
        setState({
          kind: "error",
          message: isMfaRequired(err) ? "Denetim kaydı için iki aşamalı doğrulamayla giriş yapın." : describeError(err),
        });
      },
    );
    return () => controller.abort();
  }, [key, nonce]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { state, reload };
}
