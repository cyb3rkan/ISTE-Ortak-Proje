/**
 * Threat-intelligence provider catalogue shown next to the user's own keys.
 *
 * SOURCE (verified): backend `ioc_enricher/enricher.py::_init_providers`
 * defines these six providers; ids match `RiskDTO.breakdown` and
 * `components/risk/ScoreBreakdown.tsx`. Supported IOC types and the official
 * API documentation links come from the `ioc_enricher/providers/*.py` module
 * docstrings. Verify a provider in the backend before adding it here.
 */

import type { IocGroup } from "@/lib/iocKind";

export type ProviderId = "virustotal" | "abuseipdb" | "shodan" | "otx" | "greynoise" | "zerobounce";

export interface ProviderInfo {
  id: ProviderId;
  name: string;
  iocTypes: string;
  /** IOC groups the backend provider supports (SUPPORTED_IOC_TYPES, verified 2026-11-10). */
  supports: readonly IocGroup[];
  /** Official API documentation (not a key-acquisition guide). */
  docsUrl: string;
  /** Signals the backend scores from this provider (core/scoring.py, verified 2026-11-10). */
  checks: readonly string[];
}

export const PROVIDERS: readonly ProviderInfo[] = Object.freeze([
  {
    id: "virustotal",
    checks: ["Zararlı / şüpheli motor oranı", "Şüpheli motorlar ek puan"],
    supports: ["ip", "domain", "url", "hash"],
    name: "VirusTotal",
    iocTypes: "IPv4, IPv6, domain, URL, MD5, SHA1, SHA256",
    docsUrl: "https://developers.virustotal.com/reference/overview",
  },
  {
    id: "abuseipdb",
    checks: ["Kötüye kullanım güven skoru", "Şikâyet sayısı", "Tor çıkış düğümü"],
    supports: ["ip"],
    name: "AbuseIPDB",
    iocTypes: "IPv4, IPv6",
    docsUrl: "https://docs.abuseipdb.com/",
  },
  {
    id: "shodan",
    checks: ["Riskli açık portlar", "Bilinen CVE'ler"],
    supports: ["ip", "domain"],
    name: "Shodan",
    iocTypes: "IPv4, IPv6, domain",
    docsUrl: "https://developer.shodan.io/api",
  },
  {
    id: "otx",
    checks: ["Topluluk tehdit kayıtları (pulse)"],
    supports: ["ip", "domain", "url", "hash"],
    name: "AlienVault OTX",
    iocTypes: "IPv4, IPv6, domain, URL, MD5, SHA1, SHA256",
    docsUrl: "https://otx.alienvault.com/api",
  },
  {
    id: "greynoise",
    checks: ["Zararlı sınıflandırma", "İnternet tarayıcı gürültüsü", "Bilinen iyi altyapı (RIOT)"],
    supports: ["ip"],
    name: "GreyNoise",
    iocTypes: "IPv4, IPv6",
    docsUrl: "https://docs.greynoise.io/",
  },
  {
    id: "zerobounce",
    checks: ["Toxic / spam tuzağı / abuse", "Tek kullanımlık adres", "Yeni açılmış domain"],
    supports: ["email"],
    name: "ZeroBounce",
    iocTypes: "e-posta",
    docsUrl: "https://www.zerobounce.net/docs/email-validation-api-quickstart/v2-validate-emails",
  },
]);

/** Catalogue entry for a name reported by GET /providers (same display names). */
export function findProviderByName(name: string): ProviderInfo | undefined {
  const wanted = name.trim().toLowerCase();
  return PROVIDERS.find((provider) => provider.name.toLowerCase() === wanted);
}

export function findProvider(id: string | undefined): ProviderInfo | undefined {
  return PROVIDERS.find((provider) => provider.id === id);
}

/** Providers that can answer for an IOC group, in catalogue order. */
export function providersFor(group: IocGroup): readonly ProviderInfo[] {
  return PROVIDERS.filter((provider) => provider.supports.includes(group));
}
