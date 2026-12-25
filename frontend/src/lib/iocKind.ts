/**
 * Client-side IOC type *hint* for the analysis form.
 *
 * Mirrors the order and patterns of the backend `IOCValidator._detect_type`
 * (ioc_enricher/core/validator.py). It only drives UI hints (the "Algılanan
 * tür" badge and the sources card); the server validates and decides.
 */
export type IocKind = "ipv4" | "ipv6" | "md5" | "sha1" | "sha256" | "url" | "email" | "domain";
export type IocGroup = "ip" | "domain" | "url" | "hash" | "email";

export const IOC_KIND_LABEL: Readonly<Record<IocKind, string>> = Object.freeze({
  ipv4: "IPv4",
  ipv6: "IPv6",
  md5: "MD5",
  sha1: "SHA1",
  sha256: "SHA256",
  url: "URL",
  email: "E-posta",
  domain: "Domain",
});

export const IOC_GROUPS: ReadonlyArray<{ group: IocGroup; label: string }> = Object.freeze([
  { group: "ip", label: "IP" },
  { group: "domain", label: "Domain" },
  { group: "url", label: "URL" },
  { group: "hash", label: "Hash" },
  { group: "email", label: "E-posta" },
]);

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_CHARS_RE = /^[0-9a-fA-F:.]+$/;
const MD5_RE = /^[a-fA-F0-9]{32}$/;
const SHA1_RE = /^[a-fA-F0-9]{40}$/;
const SHA256_RE = /^[a-fA-F0-9]{64}$/;
const URL_RE = /^https?:\/\//i;
const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
const DOMAIN_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
const MAX_LEN = 2048;

function isIpv6(value: string): boolean {
  if (!value.includes(":") || !IPV6_CHARS_RE.test(value)) return false;
  try {
    // The URL parser implements the full IPv6 grammar (::, embedded IPv4).
    new URL(`http://[${value}]/`);
    return true;
  } catch {
    return false;
  }
}

/** Best-effort type of a typed indicator; `null` when empty or not recognised. */
export function detectIocKind(raw: string): IocKind | null {
  const value = raw.trim();
  if (!value || value.length > MAX_LEN) return null;
  if (IPV4_RE.test(value)) return "ipv4";
  if (isIpv6(value)) return "ipv6";
  if (MD5_RE.test(value)) return "md5";
  if (SHA1_RE.test(value)) return "sha1";
  if (SHA256_RE.test(value)) return "sha256";
  if (URL_RE.test(value)) return "url";
  if (EMAIL_RE.test(value)) return "email";
  if (value.length <= 253 && DOMAIN_RE.test(value)) return "domain";
  return null;
}

export function groupOf(kind: IocKind): IocGroup {
  switch (kind) {
    case "ipv4":
    case "ipv6":
      return "ip";
    case "md5":
    case "sha1":
    case "sha256":
      return "hash";
    default:
      return kind;
  }
}
