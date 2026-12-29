/**
 * Addresses and names that only mean something inside a private network, or
 * are reserved. Mirrors the backend's `_is_internal_target`
 * (ioc_enricher/core/validator.py), which refuses them; this copy only lets
 * the log extraction leave them out, together with suffixes local networks
 * commonly use (see LOCAL_SUFFIXES). The documentation ranges (192.0.2.0/24,
 * 2001:db8::/32 …) are allowed there, so they are allowed here.
 */
import { detectIocKind } from "@/lib/iocKind";

const INTERNAL_V4: ReadonlyArray<[base: string, bits: number]> = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
/** Not on the backend's list: no public TLD, but routers and domains use them ("OPNsense.localdomain"). */
const LOCAL_SUFFIXES = ["localdomain", "lan", "home", "corp", "intranet", "private"];
const INTERNAL_SUFFIXES = ["localhost", "local", "internal", "home.arpa", ...LOCAL_SUFFIXES];

function v4Number(ip: string): number {
  return ip.split(".").reduce((n, part) => n * 256 + Number(part), 0);
}

function isInternalV4(n: number): boolean {
  return INTERNAL_V4.some(([base, bits]) => {
    const size = 2 ** (32 - bits);
    return Math.floor(n / size) === Math.floor(v4Number(base) / size);
  });
}

/** The eight 16-bit groups of an IPv6 address in the URL parser's normal form ("::1"). */
function v6Groups(normal: string): number[] {
  const [head, tail] = normal.split("::");
  const parse = (part: string | undefined) => (part ? part.split(":").map((g) => Number.parseInt(g, 16)) : []);
  const left = parse(head);
  const right = parse(tail);
  return tail === undefined ? left : [...left, ...Array<number>(8 - left.length - right.length).fill(0), ...right];
}

function isInternalV6(normal: string): boolean {
  const g = v6Groups(normal);
  const v4 = (hi: number, lo: number) => isInternalV4(g[hi] * 65536 + g[lo]);
  const zero = (from: number, to: number) => g.slice(from, to).every((x) => x === 0);
  if (zero(0, 7) && g[7] <= 1) return true; // :: and ::1
  if (zero(0, 5) && g[5] === 0xffff) return v4(6, 7); // IPv4-mapped
  if (zero(0, 6)) return v4(6, 7); // IPv4-compatible
  if (g[0] === 0x2002) return v4(1, 2); // 6to4
  if (g[0] === 0x64 && g[1] === 0xff9b && zero(2, 6)) return v4(6, 7); // NAT64
  return (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00;
}

/** `host` as the URL parser writes it: IPv6 in brackets, 127.1 as 127.0.0.1. */
function isInternalHost(host: string): boolean {
  if (host.startsWith("[")) return isInternalV6(host.slice(1, -1));
  const name = host.replace(/\.$/, "").toLowerCase();
  if (detectIocKind(name) === "ipv4") return isInternalV4(v4Number(name));
  return INTERNAL_SUFFIXES.some((s) => name === s || name.endsWith(`.${s}`));
}

/** True when a recognised indicator names an internal or reserved address or host. */
export function isInternalTarget(value: string): boolean {
  switch (detectIocKind(value)) {
    case "ipv4":
    case "domain":
      return isInternalHost(value);
    case "ipv6":
      return isInternalHost(new URL(`http://[${value}]/`).hostname);
    case "email":
      return isInternalHost(value.slice(value.lastIndexOf("@") + 1));
    case "url":
      try {
        return isInternalHost(new URL(value).hostname);
      } catch {
        return false;
      }
    default:
      return false;
  }
}
