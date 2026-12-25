/**
 * Which providers will answer, given the user's verified keys (strict
 * own-key mode). Shared by the analysis sources card and the batch form.
 */
import type { ProviderKeyGateState } from "@/hooks/useProviderKeyStatus";
import type { IocGroup } from "@/lib/iocKind";
import { providersFor } from "@/lib/providerCatalog";

/** Verified provider ids, or `null` when the key state is not known. */
export function verifiedProviderIds(state: ProviderKeyGateState): ReadonlySet<string> | null {
  if (state.kind === "ready") return new Set(state.verified.map((key) => key.provider));
  if (state.kind === "missing") return new Set();
  return null;
}

export interface GroupCoverage {
  ready: number;
  total: number;
}

export function groupCoverage(group: IocGroup, verified: ReadonlySet<string>): GroupCoverage {
  const providers = providersFor(group);
  return { ready: providers.filter((p) => verified.has(p.id)).length, total: providers.length };
}
