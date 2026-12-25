/**
 * The signed-in user's own provider keys (status, last4, checked_at — never
 * the key itself) for display. `null` when not applicable (auth disabled,
 * anonymous, bootstrap admin without a stored account) or when the list
 * cannot be read; callers then show the server configuration instead.
 */
import { useEffect, useState } from "react";

import { listProviderKeys } from "@/auth/providerKeysApi";
import type { ProviderKey } from "@/auth/providerKeysApi";
import { useAuth } from "@/auth/useAuth";
import { config } from "@/lib/config";

export function useOwnProviderKeys(): readonly ProviderKey[] | null {
  const { status, user } = useAuth();
  // Same rule as "API Key'lerim": only stored accounts (they have an e-mail) hold keys.
  const storedAccount =
    config.authMode === "jwt" && status === "authenticated" && !!user && user.email !== undefined;
  const [keys, setKeys] = useState<readonly ProviderKey[] | null>(null);

  useEffect(() => {
    if (!storedAccount) {
      setKeys(null);
      return;
    }
    const controller = new AbortController();
    listProviderKeys(controller.signal)
      .then((list) => {
        if (!controller.signal.aborted) setKeys(list.keys);
      })
      .catch(() => {
        if (!controller.signal.aborted) setKeys(null);
      });
    return () => controller.abort();
  }, [storedAccount]);

  return keys;
}
