/**
 * Kullanıcının kendi provider API key'leri — `/me/provider-keys`.
 *
 * Sözleşme: docs/tr/security/accounts-api-contract.md. Ham key yalnızca
 * `saveProviderKey` gövdesinde bir kez gönderilir; backend onu hiçbir yanıtta
 * geri döndürmez. Bu modül key'i saklamaz, loglamaz.
 */

import { ApiError, apiRequest } from "@/lib/api";

export type ProviderKeyId =
  | "virustotal"
  | "abuseipdb"
  | "shodan"
  | "otx"
  | "crowdsec"
  | "zerobounce";

export type ProviderKeyStatus =
  | "not_configured"
  | "saved_unverified"
  | "verified"
  | "invalid"
  | "permission_denied"
  | "rate_limited"
  | "provider_unreachable"
  | "unexpected_error";

export interface ProviderKey {
  provider: ProviderKeyId;
  name: string;
  status: ProviderKeyStatus;
  last4: string | null;
  updated_at: string | null;
  checked_at: string | null;
  server_key_configured: boolean;
}

export interface ProviderKeyList {
  encryption_configured: boolean;
  keys: ProviderKey[];
}

const PROVIDERS: ReadonlySet<string> = new Set([
  "virustotal", "abuseipdb", "shodan", "otx", "crowdsec", "zerobounce",
]);
const STATUSES: ReadonlySet<string> = new Set([
  "not_configured", "saved_unverified", "verified", "invalid", "permission_denied",
  "rate_limited", "provider_unreachable", "unexpected_error",
]);

function isProviderKey(value: unknown): value is ProviderKey {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  const optionalText = (x: unknown) => x === null || typeof x === "string";
  return (
    typeof v.provider === "string" && PROVIDERS.has(v.provider) &&
    typeof v.name === "string" &&
    typeof v.status === "string" && STATUSES.has(v.status) &&
    optionalText(v.last4) && optionalText(v.updated_at) && optionalText(v.checked_at) &&
    typeof v.server_key_configured === "boolean"
  );
}

function expectKey(value: unknown): ProviderKey {
  if (!isProviderKey(value)) {
    throw new ApiError("Sunucudan beklenmeyen bir provider key yanıtı alındı.", 200, null);
  }
  return value;
}

function keyPath(provider: ProviderKeyId, action = ""): string {
  if (!PROVIDERS.has(provider)) throw new ApiError("Geçersiz provider.", 0, null);
  return `/me/provider-keys/${provider}${action}`;
}

/** GET /me/provider-keys */
export async function listProviderKeys(signal?: AbortSignal): Promise<ProviderKeyList> {
  const result = await apiRequest<unknown>("/me/provider-keys", { signal });
  const body = (result ?? {}) as { encryption_configured?: unknown; keys?: unknown };
  if (typeof body.encryption_configured !== "boolean" || !Array.isArray(body.keys)) {
    throw new ApiError("Sunucudan beklenmeyen bir provider key listesi alındı.", 200, null);
  }
  return { encryption_configured: body.encryption_configured, keys: body.keys.map(expectKey) };
}

/**
 * POST /me/provider-keys/{provider} — key provider'da denenir (en fazla 15 sn),
 * yalnızca kabul edilirse kaydedilir. Key geri dönmez.
 */
export async function saveProviderKey(provider: ProviderKeyId, apiKey: string): Promise<ProviderKey> {
  return expectKey(
    await apiRequest<unknown>(keyPath(provider), { method: "POST", body: { api_key: apiKey } }),
  );
}

/** POST /me/provider-keys/{provider}/check — provider'da canlı doğrulama. */
export async function checkProviderKey(provider: ProviderKeyId): Promise<ProviderKey> {
  return expectKey(await apiRequest<unknown>(keyPath(provider, "/check"), { method: "POST" }));
}

/** DELETE /me/provider-keys/{provider} */
export async function deleteProviderKey(provider: ProviderKeyId): Promise<ProviderKey> {
  return expectKey(await apiRequest<unknown>(keyPath(provider), { method: "DELETE" }));
}

/** İstemci tarafı ön kontrol (backend aynı kuralı zorlar): 8–256, boşluksuz ASCII. */
export function validateProviderKeyInput(value: string): string | null {
  if (value.length < 8) return "API key en az 8 karakter olmalı.";
  if (value.length > 256) return "API key en fazla 256 karakter olabilir.";
  if (!/^[\x21-\x7e]+$/.test(value)) return "API key boşluk veya ASCII dışı karakter içeremez.";
  return null;
}
