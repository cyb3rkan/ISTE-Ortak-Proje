/**
 * Threat-intelligence provider catalogue shown next to the user's own keys.
 *
 * SOURCE (verified): backend `ioc_enricher/enricher.py::_init_providers`
 * defines these six providers; ids match `RiskDTO.breakdown` and
 * `components/risk/ScoreBreakdown.tsx`. Supported IOC types and the official
 * API documentation links come from the `ioc_enricher/providers/*.py` module
 * docstrings. Verify a provider in the backend before adding it here.
 */

export type ProviderId = "virustotal" | "abuseipdb" | "shodan" | "otx" | "greynoise" | "zerobounce";

export interface ProviderInfo {
  id: ProviderId;
  name: string;
  iocTypes: string;
  /** Official API documentation (not a key-acquisition guide). */
  docsUrl: string;
}

export const PROVIDERS: readonly ProviderInfo[] = Object.freeze([
  {
    id: "virustotal",
    name: "VirusTotal",
    iocTypes: "IPv4, IPv6, domain, URL, MD5, SHA1, SHA256",
    docsUrl: "https://developers.virustotal.com/reference/overview",
  },
  {
    id: "abuseipdb",
    name: "AbuseIPDB",
    iocTypes: "IPv4, IPv6",
    docsUrl: "https://docs.abuseipdb.com/",
  },
  {
    id: "shodan",
    name: "Shodan",
    iocTypes: "IPv4, IPv6, domain",
    docsUrl: "https://developer.shodan.io/api",
  },
  {
    id: "otx",
    name: "AlienVault OTX",
    iocTypes: "IPv4, IPv6, domain, URL, MD5, SHA1, SHA256",
    docsUrl: "https://otx.alienvault.com/api",
  },
  {
    id: "greynoise",
    name: "GreyNoise",
    iocTypes: "IPv4, IPv6",
    docsUrl: "https://docs.greynoise.io/",
  },
  {
    id: "zerobounce",
    name: "ZeroBounce",
    iocTypes: "e-posta",
    docsUrl: "https://www.zerobounce.net/docs/email-validation-api-quickstart/v2-validate-emails",
  },
]);

export function findProvider(id: string | undefined): ProviderInfo | undefined {
  return PROVIDERS.find((provider) => provider.id === id);
}
