/**
 * Can the signed-in user start an analysis? (strict own-key mode)
 *
 * The backend enriches a signed-in user's request only with their own
 * *verified* provider keys and refuses it otherwise (403
 * `provider-key-required`). This hook reads `/me/provider-keys` so the UI can
 * say so before the user tries. It is a convenience only — the server
 * enforces the rule; when the list cannot be read the UI does not block.
 *
 * Re-reads on mount, so coming back from "API Key'lerim" shows the new state.
 */
import { useCallback, useEffect, useState } from "react";

import { listProviderKeys } from "@/auth/providerKeysApi";
import type { ProviderKey } from "@/auth/providerKeysApi";
import { useAuth } from "@/auth/useAuth";
import { ApiError } from "@/lib/api";
import { config } from "@/lib/config";

export type ProviderKeyGateState =
  /** Not in JWT mode: nothing to check, nothing blocked. */
  | { kind: "not-applicable" }
  | { kind: "checking" }
  /** At least one verified key: the analysis uses exactly these providers. */
  | { kind: "ready"; verified: readonly ProviderKey[] }
  /** No verified key; `unverified` keys were saved but not (or not successfully) checked. */
  | { kind: "missing"; unverified: number }
  /** Signed in without a stored account (the bootstrap admin): cannot hold keys. */
  | { kind: "account-required" }
  /** The server has no key encryption: no key can be stored. */
  | { kind: "unavailable" }
  /** The list could not be read; the server still decides. */
  | { kind: "error" };

export interface ProviderKeyStatus {
  state: ProviderKeyGateState;
  /** False while checking and whenever the server would refuse the analysis. */
  canAnalyze: boolean;
  reload: () => void;
}

const ALLOWED: ReadonlySet<ProviderKeyGateState["kind"]> = new Set(["not-applicable", "ready", "error"]);

function stateOf(keys: readonly ProviderKey[], encryption: boolean): ProviderKeyGateState {
  const verified = keys.filter((k) => k.status === "verified");
  if (verified.length > 0) return { kind: "ready", verified };
  if (!encryption) return { kind: "unavailable" };
  return { kind: "missing", unverified: keys.filter((k) => k.status !== "not_configured").length };
}

function isStoredAccountRequired(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    err.status === 403 &&
    typeof err.problem?.type === "string" &&
    err.problem.type.endsWith("/stored-account-required")
  );
}

export function useProviderKeyStatus(): ProviderKeyStatus {
  const { status, user } = useAuth();
  const jwt = config.authMode === "jwt";
  const signedIn = jwt && status === "authenticated" && !!user;
  // The bootstrap admin is the only account without an e-mail (same rule as
  // the "API Key'lerim" page): it cannot store keys, so nothing is fetched.
  const storedAccount = signedIn && user?.email !== undefined;

  const [state, setState] = useState<ProviderKeyGateState>(
    jwt ? { kind: "checking" } : { kind: "not-applicable" },
  );
  const [nonce, setNonce] = useState(0);
  const reload = useCallback(() => setNonce((n) => n + 1), []);

  useEffect(() => {
    if (!jwt) {
      setState({ kind: "not-applicable" });
      return;
    }
    if (!signedIn) {
      setState({ kind: "checking" });
      return;
    }
    if (!storedAccount) {
      setState({ kind: "account-required" });
      return;
    }
    const controller = new AbortController();
    let active = true;
    setState({ kind: "checking" });
    listProviderKeys(controller.signal)
      .then((list) => {
        if (active) setState(stateOf(list.keys, list.encryption_configured));
      })
      .catch((err: unknown) => {
        if (!active || (err instanceof DOMException && err.name === "AbortError")) return;
        setState(isStoredAccountRequired(err) ? { kind: "account-required" } : { kind: "error" });
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [jwt, signedIn, storedAccount, nonce]);

  return { state, canAnalyze: ALLOWED.has(state.kind), reload };
}
